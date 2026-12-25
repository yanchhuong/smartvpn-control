package com.smartaxus.vpn.cloud.signing;

import java.io.IOException;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Signs the device list that Local Servers fetch (Phase 2 slice 2.2, D-SVPN-025) with its own online
 * key, purpose {@code server-snapshot}, listed in the same key set as the configuration key. The two
 * keys are never the same, so a snapshot can never pass as a device configuration, or the reverse.
 *
 * <p>The key is optional: a Cloud with no Local Servers needs none, and without it every snapshot call
 * answers 503. When it is set, Cloud refuses to start unless the key set lists it for snapshots, it
 * is valid now, and its file passes the configuration key's checks.
 */
@Component
public class SnapshotSigner {

    public static final String PAGE_TYPE = "svpn-snapshot+jws";
    public static final String CURRENT_TYPE = "svpn-snapshot-current+jws";

    private static final Logger log = LoggerFactory.getLogger(SnapshotSigner.class);

    private final Clock clock;
    private final KeySet keySet;
    private final Duration lifetime;
    private final KeySet.Key key;
    private final PrivateKey privateKey;

    public SnapshotSigner(CloudProperties properties, ConfigSigner configs, Clock clock) {
        this.clock = clock;
        this.keySet = configs.keySet();
        CloudProperties.Signing s = properties.signing();
        if (s == null || s.snapshotKeyFile() == null || s.snapshotKeyFile().isBlank()) {
            this.lifetime = null;
            this.key = null;
            this.privateKey = null;
            log.info("No snapshot key (smartvpn.signing.snapshot-key-file): Local Servers get no device list.");
            return;
        }
        if (s.snapshotLifetime() == null || s.snapshotLifetime().isNegative() || s.snapshotLifetime().isZero()
                || s.snapshotLifetime().compareTo(Duration.ofDays(7)) > 0) {
            throw new IllegalStateException("smartvpn.signing.snapshot-lifetime must be more than 0 and at most 7 days");
        }
        this.lifetime = s.snapshotLifetime();
        Path keyFile = Path.of(s.snapshotKeyFile().strip());
        try {
            this.privateKey = SigningKeyFile.read(keyFile);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read the snapshot key file: " + e.getMessage(), e);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(keyFile + ": " + e.getMessage(), e);
        }
        if (SigningKeys.matches(privateKey, configs.key().publicKey())) {
            throw new IllegalStateException("The snapshot key in " + keyFile + " is the configuration key. Use a "
                    + "separate key for snapshots, listed in the key set for " + KeySet.PURPOSE_SERVER_SNAPSHOT + ".");
        }
        List<KeySet.Key> mine = keySet.keys().stream()
                .filter(k -> KeySet.PURPOSE_SERVER_SNAPSHOT.equals(k.purpose()))
                .filter(k -> SigningKeys.matches(privateKey, k.publicKey()))
                .toList();
        if (mine.isEmpty()) {
            throw new IllegalStateException("The key set (version " + keySet.version() + ") does not list the key in "
                    + keyFile + " for " + KeySet.PURPOSE_SERVER_SNAPSHOT + ". Have the offline root sign a key set "
                    + "that lists it.");
        }
        this.key = mine.getFirst();
        Instant now = clock.instant();
        if (!key.validAt(now)) {
            throw new IllegalStateException("The snapshot key " + key.keyId() + " is valid from " + key.notBefore()
                    + " to " + key.notAfter() + ", not now (" + now + ").");
        }
        log.info("Signing Local Server snapshots with key {} (valid until {}), key set version {}.", key.keyId(),
                key.notAfter(), keySet.version());
        if (Duration.between(now, key.notAfter()).compareTo(ConfigSigner.WARN_BEFORE_END) < 0) {
            log.warn("The snapshot key {} ends on {}. Make the next key and have the offline root sign a new key set.",
                    key.keyId(), key.notAfter());
        }
    }

    /** Whether a snapshot key is set up. */
    public boolean enabled() {
        return key != null;
    }

    /** The key set, the same one devices get: a Local Server checks it against its built-in root. */
    public KeySet keySet() {
        return keySet;
    }

    /** Issue time and end of something signed now, or 503 if there is no key or it is not valid now. */
    public ConfigSigner.Validity validity() {
        ConfigSigner.Validity v = enabled() ? ConfigSigner.window(clock.instant(), lifetime, key) : null;
        if (v == null) {
            if (enabled()) {
                log.error("The snapshot key {} is not valid now ({} to {}); no snapshot can be signed.", key.keyId(),
                        key.notBefore(), key.notAfter());
            }
            throw unavailable();
        }
        return v;
    }

    /** Signs a page ({@link #PAGE_TYPE}) or a statement ({@link #CURRENT_TYPE}): the exact JSON bytes. */
    public String sign(String type, byte[] payload) {
        if (!enabled()) {
            throw unavailable();
        }
        if (!PAGE_TYPE.equals(type) && !CURRENT_TYPE.equals(type)) {
            throw new IllegalArgumentException("Not a snapshot type: " + type);
        }
        return Jws.sign(type, key.keyId(), payload, privateKey);
    }

    public static ApiException unavailable() {
        return new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "snapshot_signing_unavailable",
                "Smart Axus Cloud cannot sign the device list right now. Try again later.");
    }
}
