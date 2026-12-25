package com.smartaxus.vpn.cloud.signing;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Signs device configurations with Cloud's online key (D-SVPN-019). At startup it reads the key, the
 * key set and the root's public key, and refuses to start unless the key set is signed by that root
 * and lists this very key, for configurations, valid now. A device that trusts the root therefore
 * accepts what this Cloud signs, and nothing else can be configured by mistake.
 *
 * <p>Rotation: list the next key in a new key set (higher version) and install it; when the next key
 * becomes valid, install its key file and restart. Cloud never holds the root's private key.
 */
@Component
public class ConfigSigner {

    public static final String CONFIG_TYPE = "svpn-config+jws";
    /** At startup, a key ending sooner than this is reported, so it is replaced in time. */
    static final Duration WARN_BEFORE_END = Duration.ofDays(14);

    private static final Logger log = LoggerFactory.getLogger(ConfigSigner.class);

    private final Clock clock;
    private final Duration lifetime;
    private final KeySet keySet;
    private final KeySet.Key key;
    private final PrivateKey privateKey;

    public ConfigSigner(CloudProperties properties, Clock clock) {
        this.clock = clock;
        CloudProperties.Signing s = properties.signing();
        if (s == null || blank(s.rootPublicKey()) || blank(s.keyFile()) || blank(s.keySetFile())) {
            throw new IllegalStateException("Signing is not set up: smartvpn.signing.root-public-key, key-file and "
                    + "key-set-file are all needed (SMARTVPN_SIGNING_ROOT_PUBLIC_KEY, SMARTVPN_SIGNING_KEY_FILE, "
                    + "SMARTVPN_SIGNING_KEY_SET_FILE). Devices accept only signed configurations.");
        }
        if (s.configLifetime() == null || s.configLifetime().isNegative() || s.configLifetime().isZero()
                || s.configLifetime().compareTo(Duration.ofDays(7)) > 0) {
            throw new IllegalStateException("smartvpn.signing.config-lifetime must be more than 0 and at most 7 days");
        }
        this.lifetime = s.configLifetime();
        byte[] root = SigningKeys.decode(s.rootPublicKey().strip());
        if (root == null) {
            throw new IllegalStateException("smartvpn.signing.root-public-key is not an Ed25519 public key in Base64url");
        }
        Path keySetFile = Path.of(s.keySetFile().strip());
        Path keyFile = Path.of(s.keyFile().strip());
        try {
            this.keySet = KeySet.verify(Files.readString(keySetFile, StandardCharsets.US_ASCII), root);
            this.privateKey = SigningKeyFile.read(keyFile);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read the signing files: " + e.getMessage(), e);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(keySetFile + ": " + e.getMessage(), e);
        }
        List<KeySet.Key> mine = keySet.keys().stream()
                .filter(k -> KeySet.PURPOSE_DEVICE_CONFIG.equals(k.purpose()))
                .filter(k -> SigningKeys.matches(privateKey, k.publicKey()))
                .toList();
        if (mine.isEmpty()) {
            throw new IllegalStateException("The key set (version " + keySet.version() + ") does not list the key in "
                    + keyFile + " for device configurations. Have the offline root sign a key set that lists it.");
        }
        this.key = mine.getFirst();
        Instant now = clock.instant();
        if (!key.validAt(now)) {
            throw new IllegalStateException("The signing key " + key.keyId() + " is valid from " + key.notBefore()
                    + " to " + key.notAfter() + ", not now (" + now + ").");
        }
        log.info("Signing device configurations with key {} (valid until {}), key set version {}.", key.keyId(),
                key.notAfter(), keySet.version());
        if (Duration.between(now, key.notAfter()).compareTo(WARN_BEFORE_END) < 0) {
            log.warn("The signing key {} ends on {}. Make the next key and have the offline root sign a new key set.",
                    key.keyId(), key.notAfter());
        }
    }

    /** The key set, exactly as installed: devices check it against the root built into them. */
    public KeySet keySet() {
        return keySet;
    }

    /** Issue time and end of a configuration signed now, or 503 if the key is not valid now. */
    public Validity validity() {
        Validity v = window(clock.instant(), lifetime, key);
        if (v == null) {
            log.error("The signing key {} is not valid now ({} to {}); no configuration can be signed.", key.keyId(),
                    key.notBefore(), key.notAfter());
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "config_signing_unavailable",
                    "Smart Axus Cloud cannot sign configurations right now. Try again later.");
        }
        return v;
    }

    /**
     * From now, in whole seconds, for {@code lifetime} but never past {@code key}'s end; null if the key
     * is not valid now or no time is left. Whole seconds, so what the reader sees is exactly what was
     * checked here.
     */
    static Validity window(Instant clockNow, Duration lifetime, KeySet.Key key) {
        Instant now = clockNow.truncatedTo(ChronoUnit.SECONDS);
        Instant keyEnd = key.notAfter().truncatedTo(ChronoUnit.SECONDS);
        Instant end = now.plus(lifetime);
        if (end.isAfter(keyEnd)) {
            end = keyEnd;
        }
        return key.validAt(now) && end.isAfter(now) ? new Validity(now, end) : null;
    }

    /** The key this Cloud signs configurations with, as the key set lists it. */
    KeySet.Key key() {
        return key;
    }

    public record Validity(Instant issuedAt, Instant expiresAt) {
    }

    /** Signs a configuration's payload, the exact JSON bytes the device will read. */
    public String sign(byte[] payload) {
        return Jws.sign(CONFIG_TYPE, key.keyId(), payload, privateKey);
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
