package com.smartaxus.vpn.local.cloud;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import com.smartaxus.vpn.local.config.LocalProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * The root keys this server trusts, built into it as into the Go Engine (D-SVPN-019 point 2).
 * Nothing is trusted on first use, and nothing Cloud sends can add a root.
 *
 * <ul>
 * <li>A release build trusts only the keys in {@value #RELEASE_ROOTS}, inside the jar. The list is
 * empty until the root key ceremony, so a release build accepts no device list until then.</li>
 * <li>A development or test build trusts only one development root, given by the setting
 * {@code smartvpn.local.cloud.dev-root-public-key} ({@code SMARTVPN_DEV_ROOT_PUBLIC_KEY}).</li>
 * <li>Whether the jar is a release build is fixed when it is built ({@value #BUILD}, filled in from
 * the Maven property {@code smartvpn.release}). A release build refuses to start when a development
 * root is set. A value other than {@code false} counts as a release build.</li>
 * </ul>
 */
@Component
public class TrustRoots {

    static final String BUILD = "trust/build.properties";
    static final String RELEASE_ROOTS = "trust/release-roots.txt";

    private static final Logger log = LoggerFactory.getLogger(TrustRoots.class);

    private final boolean release;
    private final List<byte[]> roots;

    @Autowired
    public TrustRoots(LocalProperties properties) {
        this(readRelease(), readReleaseRoots(),
                properties.cloud() == null ? null : properties.cloud().devRootPublicKey());
    }

    TrustRoots(boolean release, List<String> releaseRoots, String devRoot) {
        this.release = release;
        boolean devSet = devRoot != null && !devRoot.isBlank();
        if (release && devSet) {
            throw new IllegalStateException("This is a release build: it never trusts a development root. Remove "
                    + "SMARTVPN_DEV_ROOT_PUBLIC_KEY (smartvpn.local.cloud.dev-root-public-key).");
        }
        List<byte[]> keys = new ArrayList<>();
        if (release) {
            for (String line : releaseRoots) {
                keys.add(decode(line, RELEASE_ROOTS));
            }
        } else if (devSet) {
            keys.add(decode(devRoot.strip(), "SMARTVPN_DEV_ROOT_PUBLIC_KEY"));
        }
        this.roots = List.copyOf(keys);
        if (roots.isEmpty()) {
            log.warn("This {} build trusts no root key, so it accepts no device list from Cloud.{}",
                    release ? "release" : "development",
                    release ? "" : " Set SMARTVPN_DEV_ROOT_PUBLIC_KEY to the development root's public key.");
        } else if (!release) {
            log.warn("Development build: trusting the development root {}. A release build never does.",
                    IdentityKey.keyIdOf(roots.getFirst()));
        }
    }

    /** Raw Ed25519 public keys. Empty when this build trusts none. */
    public List<byte[]> roots() {
        return roots;
    }

    public boolean release() {
        return release;
    }

    private static byte[] decode(String text, String where) {
        byte[] raw = Jws.decodeStrict(text);
        if (raw == null || raw.length != IdentityKey.KEY_BYTES) {
            throw new IllegalStateException(where + ": a root key must be 43 characters of Base64url without padding "
                    + "(a raw 32-byte Ed25519 public key).");
        }
        return raw;
    }

    static boolean readRelease() {
        Properties p = new Properties();
        try (InputStream in = TrustRoots.class.getClassLoader().getResourceAsStream(BUILD)) {
            if (in == null) {
                return true;
            }
            p.load(in);
        } catch (IOException e) {
            return true;
        }
        return !"false".equals(p.getProperty("release", "").strip());
    }

    static List<String> readReleaseRoots() {
        try (InputStream in = TrustRoots.class.getClassLoader().getResourceAsStream(RELEASE_ROOTS)) {
            if (in == null) {
                return List.of();
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .map(String::strip)
                    .filter(l -> !l.isEmpty() && !l.startsWith("#"))
                    .toList();
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read " + RELEASE_ROOTS + " from the jar", e);
        }
    }
}
