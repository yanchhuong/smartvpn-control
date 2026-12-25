package com.smartaxus.vpn.cloud.signing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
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

/**
 * Slice 2.2: the snapshot key is optional, but when it is set Cloud starts only if the root vouches
 * for it as a {@code server-snapshot} key, valid now, separate from the configuration key. What it
 * signs never outlives the key, and each refusal names what to fix without showing the key.
 */
class SnapshotSignerTest {

    private static final Instant START = Instant.parse("2027-01-01T00:00:00Z");
    private static final Duration DAY = Duration.ofDays(1);

    private final KeyPair root = SigningKeys.generate();
    private final KeyPair online = SigningKeys.generate();
    private final KeyPair snapshot = SigningKeys.generate();

    @TempDir
    Path dir;

    private Path onlineFile;
    private Path snapshotFile;
    private String snapshotPem;
    private int sets;

    @BeforeEach
    void writeKeys() throws IOException {
        onlineFile = dir.resolve("online.key");
        SigningKeyFile.create(onlineFile, online.getPrivate());
        snapshotFile = dir.resolve("snapshot.key");
        SigningKeyFile.create(snapshotFile, snapshot.getPrivate());
        snapshotPem = Files.readString(snapshotFile);
    }

    @Test
    void withoutAKeyItSignsNothingAndAnswers503() throws Exception {
        MutableClock clock = new MutableClock(START.plus(DAY));
        for (String none : new String[] {null, "", "  "}) {
            SnapshotSigner signer = signer(clock, none, Duration.ofHours(72), List.of(config(), snap(START, 30)));
            assertThat(signer.enabled()).isFalse();
            assertThatThrownBy(signer::validity).isInstanceOf(ApiException.class)
                    .hasMessageContaining("cannot sign the device list");
            assertThatThrownBy(() -> signer.sign(SnapshotSigner.PAGE_TYPE, new byte[] {'{', '}'}))
                    .isInstanceOf(ApiException.class);
        }
    }

    @Test
    void itSignsForTheLifetimeButNeverPastItsKey() throws Exception {
        MutableClock clock = new MutableClock(START.plus(DAY).plusMillis(400));
        SnapshotSigner signer = signer(clock, snapshotFile.toString(), Duration.ofHours(72),
                List.of(config(), snap(START, 30)));
        assertThat(signer.enabled()).isTrue();
        ConfigSigner.Validity v = signer.validity();
        assertThat(v.issuedAt()).isEqualTo(START.plus(DAY));
        assertThat(v.expiresAt()).isEqualTo(START.plus(DAY).plus(Duration.ofHours(72)));

        // Signed with the snapshot key, only with the two snapshot types.
        String page = signer.sign(SnapshotSigner.PAGE_TYPE, new byte[] {'{', '}'});
        Jws.Parsed parsed = Jws.parse(page);
        assertThat(parsed.type()).isEqualTo("svpn-snapshot+jws");
        assertThat(parsed.keyId()).isEqualTo(SigningKeys.keyId(SigningKeys.raw(snapshot.getPublic())));
        assertThat(Jws.verify(parsed, SigningKeys.raw(snapshot.getPublic()))).isTrue();
        assertThat(Jws.parse(signer.sign(SnapshotSigner.CURRENT_TYPE, new byte[] {'{', '}'})).type())
                .isEqualTo("svpn-snapshot-current+jws");
        assertThatThrownBy(() -> signer.sign(ConfigSigner.CONFIG_TYPE, new byte[] {'{', '}'}))
                .isInstanceOf(IllegalArgumentException.class);

        // Two days before the key ends, the end is the key's end; after it, 503.
        clock.advance(Duration.ofDays(27));
        assertThat(signer.validity().expiresAt()).isEqualTo(START.plus(Duration.ofDays(30)));
        clock.advance(Duration.ofDays(3));
        assertThatThrownBy(signer::validity).isInstanceOf(ApiException.class);
    }

    @Test
    void itDoesNotStartUnlessTheRootVouchesForASeparateSnapshotKeyNow() throws Exception {
        MutableClock clock = new MutableClock(START.plus(DAY));
        String key = snapshotFile.toString();
        Duration life = Duration.ofHours(72);

        // The lifetime: more than nothing, at most 7 days.
        refused(clock, key, null, List.of(config(), snap(START, 30)), "snapshot-lifetime");
        refused(clock, key, Duration.ZERO, List.of(config(), snap(START, 30)), "snapshot-lifetime");
        refused(clock, key, Duration.ofDays(7).plusSeconds(1), List.of(config(), snap(START, 30)), "snapshot-lifetime");
        // A missing file, a file others can read.
        refused(clock, dir.resolve("missing.key").toString(), life, List.of(config(), snap(START, 30)), "Cannot read");
        Files.setPosixFilePermissions(snapshotFile, PosixFilePermissions.fromString("rw-r--r--"));
        refused(clock, key, life, List.of(config(), snap(START, 30)), "chmod 600");
        Files.setPosixFilePermissions(snapshotFile, PosixFilePermissions.fromString("rw-------"));
        // Not listed, listed for another purpose, or the configuration key itself.
        refused(clock, key, life, List.of(config()), "does not list the key");
        refused(clock, key, life, List.of(config(), TestSigning.key(snapshot, KeySet.PURPOSE_DEVICE_CONFIG, START,
                START.plus(Duration.ofDays(30)))), "does not list the key");
        refused(clock, onlineFile.toString(), life, List.of(config(), snap(START, 30)), "is the configuration key");
        // Listed, but not valid now: not yet, or no longer.
        refused(clock, key, life, List.of(config(), snap(START.plus(Duration.ofDays(2)), 30)), "not now");
        refused(clock, key, life, List.of(config(), TestSigning.key(snapshot, KeySet.PURPOSE_SERVER_SNAPSHOT,
                START.minus(Duration.ofDays(30)), START.plus(DAY))), "not now");

        // The same settings with a 7-day lifetime start.
        assertThat(signer(clock, key, Duration.ofDays(7), List.of(config(), snap(START, 30))).enabled()).isTrue();
    }

    // ---- Helpers ----------------------------------------------------------------------------------

    private Map<String, Object> config() {
        return TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG, START, START.plus(Duration.ofDays(60)));
    }

    private Map<String, Object> snap(Instant from, int days) {
        return TestSigning.key(snapshot, KeySet.PURPOSE_SERVER_SNAPSHOT, from, START.plus(Duration.ofDays(days)));
    }

    private SnapshotSigner signer(MutableClock clock, String snapshotKey, Duration lifetime,
            List<Map<String, Object>> keys) throws IOException {
        CloudProperties properties = props(snapshotKey, lifetime, keys);
        return new SnapshotSigner(properties, new ConfigSigner(properties, clock), clock);
    }

    private CloudProperties props(String snapshotKey, Duration lifetime, List<Map<String, Object>> keys)
            throws IOException {
        Path set = dir.resolve("keyset-" + sets++ + ".jws");
        Files.writeString(set, TestSigning.keySet(root, 1, START, keys) + "\n");
        return new CloudProperties(null, null, null, null, new CloudProperties.Signing(
                SigningKeys.encode(SigningKeys.raw(root.getPublic())), onlineFile.toString(), set.toString(),
                Duration.ofHours(72), snapshotKey, lifetime));
    }

    private void refused(MutableClock clock, String snapshotKey, Duration lifetime, List<Map<String, Object>> keys,
            String reason) throws IOException {
        CloudProperties properties = props(snapshotKey, lifetime, keys);
        ConfigSigner configs = new ConfigSigner(properties, clock);
        assertThatThrownBy(() -> new SnapshotSigner(properties, configs, clock)).as(reason)
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(reason)
                .satisfies(e -> assertThat(e.getMessage()).doesNotContain(
                        snapshotPem.lines().filter(l -> !l.startsWith("-----")).findFirst().orElseThrow()));
    }
}
