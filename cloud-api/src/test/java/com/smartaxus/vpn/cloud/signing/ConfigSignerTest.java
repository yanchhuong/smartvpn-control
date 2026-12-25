package com.smartaxus.vpn.cloud.signing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import com.smartaxus.vpn.cloud.support.MutableClock;
import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;

/**
 * D-SVPN-019: Cloud starts only with a signing key the root vouches for, and never signs a
 * configuration that outlives its key. Each refusal names what to fix and never shows the key.
 */
class ConfigSignerTest {

    private static final Instant START = Instant.parse("2027-01-01T00:00:00Z");
    private static final Duration DAY = Duration.ofDays(1);

    private final KeyPair root = SigningKeys.generate();
    private final KeyPair online = SigningKeys.generate();

    @TempDir
    Path dir;

    private Path keyFile;
    private String pem;

    @BeforeEach
    void writeKey() throws IOException {
        keyFile = dir.resolve("online.key");
        SigningKeyFile.create(keyFile, online.getPrivate());
        pem = Files.readString(keyFile);
    }

    @Test
    void itSignsForADayAndNeverPastItsKey() throws Exception {
        Instant notAfter = START.plus(KeySet.MAX_KEY_LIFETIME);
        MutableClock clock = new MutableClock(START.plus(DAY).plusMillis(250));
        ConfigSigner signer = signer(clock, Duration.ofHours(24),
                List.of(TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG, START, notAfter)));

        // Whole seconds; a day long.
        ConfigSigner.Validity v = signer.validity();
        assertThat(v.issuedAt()).isEqualTo(START.plus(DAY));
        assertThat(v.expiresAt()).isEqualTo(START.plus(DAY).plus(DAY));

        // What it signs is a configuration, under the key's own ID, checked by the key in the set.
        String jws = signer.sign("{\"x\":1}".getBytes(StandardCharsets.UTF_8));
        Jws.Parsed parsed = Jws.parse(jws);
        assertThat(parsed.type()).isEqualTo(ConfigSigner.CONFIG_TYPE).isEqualTo("svpn-config+jws");
        assertThat(parsed.keyId()).isEqualTo(SigningKeys.keyId(SigningKeys.raw(online.getPublic())));
        assertThat(Jws.verify(parsed, signer.keySet().keys().getFirst().publicKey())).isTrue();
        assertThat(signer.keySet().jws()).isEqualTo(Files.readString(dir.resolve("keyset.jws")).strip());

        // Near the key's end, a configuration ends with the key.
        clock.advance(Duration.between(clock.instant(), notAfter.minus(Duration.ofHours(1))));
        v = signer.validity();
        assertThat(v.expiresAt()).isEqualTo(notAfter);
        assertThat(v.expiresAt()).isAfter(v.issuedAt());

        // From the key's end, nothing is signed: 503, which the device shows as "Cloud busy".
        clock.advance(Duration.ofHours(1));
        assertThatThrownBy(signer::validity).isInstanceOfSatisfying(ApiException.class, e -> {
            assertThat(e.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
            assertThat(e.error()).isEqualTo("config_signing_unavailable");
        });
    }

    @Test
    void aKeyEndingWithinASecondSignsNothingRatherThanAConfigurationThatIsAlreadyOver() throws Exception {
        // A key set may give times with fractions of a second; configurations carry whole seconds.
        Instant notAfter = START.plus(Duration.ofDays(10)).plusMillis(500);
        MutableClock clock = new MutableClock(START.plus(DAY));
        ConfigSigner signer = signer(clock, Duration.ofHours(24),
                List.of(TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG, START, notAfter)));
        clock.advance(Duration.between(clock.instant(), START.plus(Duration.ofDays(10)).minusSeconds(1)));
        assertThat(signer.validity().expiresAt()).isEqualTo(START.plus(Duration.ofDays(10)));
        clock.advance(Duration.ofMillis(1100));   // still before notAfter, but in its last second
        assertThatThrownBy(signer::validity).isInstanceOf(ApiException.class);
    }

    @Test
    void theLifetimeIsASetting() throws Exception {
        MutableClock clock = new MutableClock(START.plus(DAY));
        ConfigSigner signer = signer(clock, Duration.ofHours(1),
                List.of(TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG, START, START.plus(Duration.ofDays(30)))));
        assertThat(signer.validity().expiresAt()).isEqualTo(START.plus(DAY).plus(Duration.ofHours(1)));
    }

    @Test
    void itDoesNotStartWithoutAllThreeSettings() throws Exception {
        String rootKey = SigningKeys.encode(SigningKeys.raw(root.getPublic()));
        String set = writeKeySet(List.of(goodKey())).toString();
        String key = keyFile.toString();
        MutableClock clock = new MutableClock(START.plus(DAY));
        refused(new CloudProperties(null, null, null, null, null), clock, "Signing is not set up");
        refused(props(null, key, set, DAY), clock, "Signing is not set up");
        refused(props(" ", key, set, DAY), clock, "Signing is not set up");
        refused(props(rootKey, "", set, DAY), clock, "Signing is not set up");
        refused(props(rootKey, key, null, DAY), clock, "Signing is not set up");
        refused(props(rootKey, key, set, null), clock, "config-lifetime");
        refused(props(rootKey, key, set, Duration.ZERO), clock, "config-lifetime");
        refused(props(rootKey, key, set, Duration.ofHours(-1)), clock, "config-lifetime");
        refused(props(rootKey, key, set, Duration.ofDays(7).plusSeconds(1)), clock, "config-lifetime");
        refused(props("not-a-key", key, set, DAY), clock, "root-public-key");
        refused(props(rootKey, dir.resolve("missing.key").toString(), set, DAY), clock, "Cannot read");
        refused(props(rootKey, key, dir.resolve("missing.jws").toString(), DAY), clock, "Cannot read");
        // The same settings with a 7-day lifetime start.
        assertThat(new ConfigSigner(props(rootKey, key, set, Duration.ofDays(7)), clock).keySet().version()).isEqualTo(1);
    }

    @Test
    void itDoesNotStartUnlessTheRootVouchesForThisKeyNow() throws Exception {
        MutableClock clock = new MutableClock(START.plus(DAY));
        String rootKey = SigningKeys.encode(SigningKeys.raw(root.getPublic()));
        String key = keyFile.toString();

        // A key set from another root.
        KeyPair otherRoot = SigningKeys.generate();
        Path foreign = dir.resolve("foreign.jws");
        Files.writeString(foreign, TestSigning.keySet(otherRoot, 1, START, List.of(goodKey())));
        refused(props(rootKey, key, foreign.toString(), DAY), clock, "not by the configured root key");

        // A key set changed after the root signed it.
        String signed = TestSigning.keySet(root, 1, START, List.of(goodKey()));
        String[] parts = signed.split("\\.");
        String changedPayload = new String(java.util.Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                .replace("\"version\":1", "\"version\":2");
        Path tampered = dir.resolve("tampered.jws");
        Files.writeString(tampered, parts[0] + "." + Jws.encode(changedPayload.getBytes(StandardCharsets.UTF_8))
                + "." + parts[2]);
        refused(props(rootKey, key, tampered.toString(), DAY), clock, "does not verify");

        // A key set that lists only other keys, or this key for another purpose.
        KeyPair other = SigningKeys.generate();
        refused(props(rootKey, key, writeKeySet(List.of(TestSigning.key(other, KeySet.PURPOSE_DEVICE_CONFIG, START,
                START.plus(Duration.ofDays(30))))).toString(), DAY), clock, "does not list the key");
        refused(props(rootKey, key, writeKeySet(List.of(TestSigning.key(online, "relay-config", START,
                START.plus(Duration.ofDays(30))))).toString(), DAY), clock, "does not list the key");

        // This key, but not valid now: not yet, or no longer.
        refused(props(rootKey, key, writeKeySet(List.of(TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG,
                START.plus(Duration.ofDays(2)), START.plus(Duration.ofDays(30))))).toString(), DAY), clock, "not now");
        refused(props(rootKey, key, writeKeySet(List.of(TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG,
                START.minus(Duration.ofDays(30)), START.plus(DAY)))).toString(), DAY), clock, "not now");

        // A key file others can read.
        Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-r--r--"));
        refused(props(rootKey, key, writeKeySet(List.of(goodKey())).toString(), DAY), clock, "chmod 600");
        Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-------"));

        // Among other keys, this one is found.
        ConfigSigner signer = new ConfigSigner(props(rootKey, key, writeKeySet(List.of(
                TestSigning.key(other, KeySet.PURPOSE_DEVICE_CONFIG, START, START.plus(Duration.ofDays(30))),
                goodKey())).toString(), DAY), clock);
        assertThat(Jws.parse(signer.sign(new byte[] {'{', '}'})).keyId())
                .isEqualTo(SigningKeys.keyId(SigningKeys.raw(online.getPublic())));
    }

    // ---- Helpers -------------------------------------------------------------------------------

    private Map<String, Object> goodKey() {
        return TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG, START, START.plus(Duration.ofDays(30)));
    }

    private int sets;

    private Path writeKeySet(List<Map<String, Object>> keys) throws IOException {
        Path file = dir.resolve(sets++ == 0 ? "keyset.jws" : "keyset-" + sets + ".jws");
        Files.writeString(file, TestSigning.keySet(root, 1, START, keys) + "\n");
        return file;
    }

    private ConfigSigner signer(MutableClock clock, Duration lifetime, List<Map<String, Object>> keys)
            throws IOException {
        return new ConfigSigner(props(SigningKeys.encode(SigningKeys.raw(root.getPublic())), keyFile.toString(),
                writeKeySet(keys).toString(), lifetime), clock);
    }

    private static CloudProperties props(String rootKey, String key, String set, Duration lifetime) {
        return new CloudProperties(null, null, null, null, new CloudProperties.Signing(rootKey, key, set, lifetime, null, null));
    }

    private void refused(CloudProperties properties, MutableClock clock, String reason) {
        assertThatThrownBy(() -> new ConfigSigner(properties, clock)).as(reason)
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(reason)
                .satisfies(e -> assertThat(e.getMessage()).doesNotContain(
                        pem.lines().filter(l -> !l.startsWith("-----")).findFirst().orElseThrow()));
    }
}
