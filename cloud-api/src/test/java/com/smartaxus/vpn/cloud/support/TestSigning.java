package com.smartaxus.vpn.cloud.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.smartaxus.vpn.cloud.signing.ConfigSigner;
import com.smartaxus.vpn.cloud.signing.Jws;
import com.smartaxus.vpn.cloud.signing.KeySet;
import com.smartaxus.vpn.cloud.signing.SigningKeyFile;
import com.smartaxus.vpn.cloud.signing.SigningKeys;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The signing chain of D-SVPN-019, for tests and the local development server: a root key, which in
 * real use stays offline and is never on a server; an online key in an owner-only file; and a key set
 * the root signed, listing the online key. Made once per test run in a temporary folder.
 *
 * <p>The key set is signed here, in test code. The Cloud's main code only reads and checks key sets;
 * it never holds a root's private key.
 */
public final class TestSigning {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static Material material;

    private TestSigning() {
    }

    /**
     * The root (a key pair, as only a test has it), the online keys for configurations and for Local
     * Server snapshots, and the files the API reads.
     */
    public record Material(KeyPair root, KeyPair online, Path keyFile, Path keySetFile, KeyPair snapshot,
            Path snapshotKeyFile) {

        public String rootPublicKey() {
            return SigningKeys.encode(SigningKeys.raw(root.getPublic()));
        }
    }

    public static synchronized Material get() {
        if (material == null) {
            try {
                material = create(Files.createTempDirectory("smartvpn-test-signing"));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return material;
    }

    /**
     * Makes a root, two online keys valid from a day ago for 90 days (one for device configurations,
     * one for Local Server snapshots), and a key set (version 1) listing both, in {@code dir}. Writes
     * {@code root.pub} there too: the root's public key, for building an engine or a Local Server.
     */
    public static Material create(Path dir) throws IOException {
        KeyPair root = SigningKeys.generate();
        KeyPair online = SigningKeys.generate();
        KeyPair snapshot = SigningKeys.generate();
        Path keyFile = dir.resolve("online.key");
        SigningKeyFile.create(keyFile, online.getPrivate());
        Path snapshotKeyFile = dir.resolve("snapshot.key");
        SigningKeyFile.create(snapshotKeyFile, snapshot.getPrivate());
        Instant from = Instant.now().minus(Duration.ofDays(1)).truncatedTo(ChronoUnit.SECONDS);
        Instant to = from.plus(KeySet.MAX_KEY_LIFETIME);
        String keySet = keySet(root, 1, from, List.of(key(online, KeySet.PURPOSE_DEVICE_CONFIG, from, to),
                key(snapshot, KeySet.PURPOSE_SERVER_SNAPSHOT, from, to)));
        Path keySetFile = dir.resolve("keyset.jws");
        Files.writeString(keySetFile, keySet + "\n", StandardCharsets.US_ASCII);
        Files.writeString(dir.resolve("root.pub"), SigningKeys.encode(SigningKeys.raw(root.getPublic())) + "\n",
                StandardCharsets.US_ASCII);
        return new Material(root, online, keyFile, keySetFile, snapshot, snapshotKeyFile);
    }

    /** A key set entry. */
    public static Map<String, Object> key(KeyPair online, String purpose, Instant notBefore, Instant notAfter) {
        byte[] raw = SigningKeys.raw(online.getPublic());
        Map<String, Object> k = new LinkedHashMap<>();
        k.put("kid", SigningKeys.keyId(raw));
        k.put("purpose", purpose);
        k.put("publicKey", SigningKeys.encode(raw));
        k.put("notBefore", notBefore.toString());
        k.put("notAfter", notAfter.toString());
        return k;
    }

    /** A key set signed by {@code root}, as the offline tool makes one. */
    public static String keySet(KeyPair root, long version, Instant issuedAt, List<Map<String, Object>> keys) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("version", version);
        payload.put("issuedAt", issuedAt.toString());
        payload.put("keys", keys);
        return signedBy(root, KeySet.TYPE, JSON.writeValueAsBytes(payload));
    }

    /** Any payload signed by {@code key}, with the given type and that key's ID. */
    public static String signedBy(KeyPair key, String type, byte[] payload) {
        return Jws.sign(type, SigningKeys.keyId(SigningKeys.raw(key.getPublic())), payload, key.getPrivate());
    }

    /**
     * Checks an answer to GET /config the way a device does: the key set against the root, then the
     * configuration against a key in the set, for device configurations. Returns the configuration's
     * payload. Throws AssertionError if any check fails.
     */
    public static JsonNode verifiedConfig(String answer) {
        JsonNode body = JSON.readTree(answer);
        KeySet keys;
        try {
            keys = KeySet.verify(body.get("keySet").asString(), SigningKeys.raw(get().root().getPublic()));
        } catch (IllegalArgumentException e) {
            throw new AssertionError("The key set does not verify: " + e.getMessage());
        }
        Jws.Parsed config = Jws.parse(body.get("config").asString());
        if (!ConfigSigner.CONFIG_TYPE.equals(config.type())) {
            throw new AssertionError("The configuration has type " + config.type());
        }
        KeySet.Key signer = keys.keys().stream().filter(k -> k.keyId().equals(config.keyId())).findFirst()
                .orElseThrow(() -> new AssertionError("The configuration's key " + config.keyId() + " is not in the key set"));
        if (!KeySet.PURPOSE_DEVICE_CONFIG.equals(signer.purpose()) || !Jws.verify(config, signer.publicKey())) {
            throw new AssertionError("The configuration's signature does not verify");
        }
        return JSON.readTree(config.payload());
    }

    /**
     * Checks an answer to a snapshot call the way a Local Server does: the key set against the root,
     * then the snapshot against a {@code server-snapshot} key in the set, with the expected type. Returns
     * the snapshot's payload. Throws AssertionError if any check fails.
     */
    public static JsonNode verifiedSnapshot(String answer, String expectedType) {
        JsonNode body = JSON.readTree(answer);
        if (!List.of("keySet", "snapshot").equals(List.copyOf(body.propertyNames()))) {
            throw new AssertionError("The answer has fields " + body.propertyNames());
        }
        KeySet keys;
        try {
            keys = KeySet.verify(body.get("keySet").asString(), SigningKeys.raw(get().root().getPublic()));
        } catch (IllegalArgumentException e) {
            throw new AssertionError("The key set does not verify: " + e.getMessage());
        }
        Jws.Parsed snapshot = Jws.parse(body.get("snapshot").asString(), Jws.MAX_SNAPSHOT_PAGE_CHARS);
        if (!expectedType.equals(snapshot.type())) {
            throw new AssertionError("The snapshot has type " + snapshot.type());
        }
        KeySet.Key signer = keys.keys().stream().filter(k -> k.keyId().equals(snapshot.keyId())).findFirst()
                .orElseThrow(() -> new AssertionError("The snapshot's key " + snapshot.keyId() + " is not in the key set"));
        if (!KeySet.PURPOSE_SERVER_SNAPSHOT.equals(signer.purpose()) || !Jws.verify(snapshot, signer.publicKey())) {
            throw new AssertionError("The snapshot's signature does not verify with a server-snapshot key");
        }
        return JSON.readTree(snapshot.payload());
    }
}
