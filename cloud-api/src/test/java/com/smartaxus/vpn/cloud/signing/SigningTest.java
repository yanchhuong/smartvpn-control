package com.smartaxus.vpn.cloud.signing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

/**
 * D-SVPN-019, the pieces under Cloud's configuration signing: the narrow JWS form, the key set signed
 * by the offline root, the key encodings, and the owner-only key file. Each refusal here is one a
 * device makes too, so Cloud never serves what a device would throw away.
 */
class SigningTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Instant T = Instant.parse("2027-01-01T00:00:00Z");

    private final KeyPair root = SigningKeys.generate();
    private final KeyPair online = SigningKeys.generate();

    @TempDir
    Path dir;

    // ---- JWS -----------------------------------------------------------------------------------

    @Test
    void aJwsIsSignedReadAndCheckedByItsKeyOnly() {
        byte[] payload = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        String jws = Jws.sign("svpn-test+jws", "kid-1", payload, online.getPrivate());
        String[] parts = jws.split("\\.");
        assertThat(parts).hasSize(3);
        assertThat(jws).doesNotContain("=").doesNotContain("+").doesNotContain("/");
        // The header has exactly these fields, always in this order.
        assertThat(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8))
                .isEqualTo("{\"alg\":\"EdDSA\",\"typ\":\"svpn-test+jws\",\"kid\":\"kid-1\"}");
        // Ed25519 is deterministic: the same inputs give the same JWS.
        assertThat(Jws.sign("svpn-test+jws", "kid-1", payload, online.getPrivate())).isEqualTo(jws);

        Jws.Parsed parsed = Jws.parse(jws);
        assertThat(parsed.type()).isEqualTo("svpn-test+jws");
        assertThat(parsed.keyId()).isEqualTo("kid-1");
        assertThat(parsed.payload()).isEqualTo(payload);
        assertThat(Jws.verify(parsed, raw(online))).isTrue();
        assertThat(Jws.verify(parsed, raw(root))).isFalse();

        // Any changed byte breaks the signature.
        String otherPayload = parts[0] + "." + Jws.encode("{\"a\":2}".getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
        assertThat(Jws.verify(Jws.parse(otherPayload), raw(online))).isFalse();
        String otherHeader = Jws.encode(("{\"alg\":\"EdDSA\",\"typ\":\"svpn-test+jws\",\"kid\":\"kid-2\"}")
                .getBytes(StandardCharsets.UTF_8)) + "." + parts[1] + "." + parts[2];
        assertThat(Jws.verify(Jws.parse(otherHeader), raw(online))).isFalse();
    }

    @Test
    void anythingButTheNarrowJwsFormIsRefused() {
        String good = Jws.sign("t", "k", "{}".getBytes(StandardCharsets.UTF_8), online.getPrivate());
        String[] p = good.split("\\.");
        String body = p[1] + "." + p[2];
        Map<String, String> bad = new LinkedHashMap<>();
        bad.put("nothing", null);
        bad.put("empty", "");
        bad.put("two parts", p[0] + "." + p[1]);
        bad.put("four parts", good + "." + p[2]);
        bad.put("an empty part", p[0] + ".." + p[2]);
        bad.put("padding", p[0] + "=." + body);
        bad.put("standard Base64", p[0] + "." + p[1] + "." + p[2].replace('-', '+').replace('_', '/') + "+");
        bad.put("non-canonical Base64", p[0] + "." + p[1] + "." + nonCanonical(p[2]));
        bad.put("a short signature", p[0] + "." + p[1] + "." + Jws.encode(new byte[63]));
        bad.put("a long signature", p[0] + "." + p[1] + "." + Jws.encode(new byte[65]));
        bad.put("alg none", header("{\"alg\":\"none\",\"typ\":\"t\",\"kid\":\"k\"}") + "." + body);
        bad.put("alg HS256", header("{\"alg\":\"HS256\",\"typ\":\"t\",\"kid\":\"k\"}") + "." + body);
        bad.put("alg Ed25519", header("{\"alg\":\"Ed25519\",\"typ\":\"t\",\"kid\":\"k\"}") + "." + body);
        bad.put("crit", header("{\"alg\":\"EdDSA\",\"typ\":\"t\",\"kid\":\"k\",\"crit\":[\"x\"]}") + "." + body);
        bad.put("an embedded key", header("{\"alg\":\"EdDSA\",\"typ\":\"t\",\"kid\":\"k\",\"jwk\":{}}") + "." + body);
        bad.put("no kid", header("{\"alg\":\"EdDSA\",\"typ\":\"t\"}") + "." + body);
        bad.put("no typ", header("{\"alg\":\"EdDSA\",\"kid\":\"k\"}") + "." + body);
        bad.put("typ a number", header("{\"alg\":\"EdDSA\",\"typ\":1,\"kid\":\"k\"}") + "." + body);
        bad.put("kid null", header("{\"alg\":\"EdDSA\",\"typ\":\"t\",\"kid\":null}") + "." + body);
        bad.put("a field twice", header("{\"alg\":\"none\",\"typ\":\"t\",\"kid\":\"k\",\"alg\":\"EdDSA\"}") + "." + body);
        bad.put("a header that is not JSON", header("EdDSA") + "." + body);
        bad.put("a header that is an array", header("[\"EdDSA\"]") + "." + body);
        bad.put("whitespace around", " " + good);
        bad.put("too long", "a".repeat(Jws.MAX_CHARS - 1) + "." + body);
        bad.forEach((why, jws) -> assertThatThrownBy(() -> Jws.parse(jws)).as(why)
                .isInstanceOf(IllegalArgumentException.class));
    }

    // ---- Key set -------------------------------------------------------------------------------

    @Test
    void aKeySetSignedByTheRootIsRead() {
        KeyPair later = SigningKeys.generate();
        String jws = TestSigning.keySet(root, 3, T, List.of(
                TestSigning.key(online, KeySet.PURPOSE_DEVICE_CONFIG, T, T.plus(KeySet.MAX_KEY_LIFETIME)),
                TestSigning.key(later, "some-later-purpose", T, T.plus(Duration.ofDays(1)))));
        KeySet set = KeySet.verify(jws + "\n", raw(root));
        assertThat(set.version()).isEqualTo(3);
        assertThat(set.issuedAt()).isEqualTo(T);
        assertThat(set.jws()).isEqualTo(jws);   // served exactly as signed
        assertThat(set.keys()).hasSize(2);
        KeySet.Key key = set.keys().getFirst();
        assertThat(key.keyId()).isEqualTo(SigningKeys.keyId(raw(online)));
        assertThat(key.purpose()).isEqualTo(KeySet.PURPOSE_DEVICE_CONFIG);
        assertThat(key.publicKey()).isEqualTo(raw(online));
        // A purpose this version does not know is kept, not an error: a later Cloud may add one.
        assertThat(set.keys().get(1).purpose()).isEqualTo("some-later-purpose");

        // Valid from notBefore, up to but not at notAfter.
        assertThat(key.validAt(T.minusSeconds(1))).isFalse();
        assertThat(key.validAt(T)).isTrue();
        assertThat(key.validAt(T.plus(KeySet.MAX_KEY_LIFETIME).minusMillis(1))).isTrue();
        assertThat(key.validAt(T.plus(KeySet.MAX_KEY_LIFETIME))).isFalse();
    }

    @Test
    void aKeySetIsRefusedUnlessTheRootSignedExactlyThisForm() {
        KeyPair stranger = SigningKeys.generate();
        String rootKid = SigningKeys.keyId(raw(root));
        Map<String, String> bad = new LinkedHashMap<>();
        bad.put("nothing", null);
        bad.put("not a JWS", "keys");
        bad.put("signed by another key, under its own ID",
                TestSigning.signedBy(stranger, KeySet.TYPE, bytes(payload(p -> { }))));
        bad.put("signed by another key, claiming to be the root",
                Jws.sign(KeySet.TYPE, rootKid, bytes(payload(p -> { })), stranger.getPrivate()));
        bad.put("another type", TestSigning.signedBy(root, "svpn-config+jws", bytes(payload(p -> { }))));
        bad.put("a payload that is not JSON", TestSigning.signedBy(root, KeySet.TYPE,
                "version 1".getBytes(StandardCharsets.UTF_8)));
        bad.put("a payload that is an array", TestSigning.signedBy(root, KeySet.TYPE,
                "[]".getBytes(StandardCharsets.UTF_8)));
        bad.put("a field twice", TestSigning.signedBy(root, KeySet.TYPE, ("{\"version\":1,\"version\":9,"
                + "\"issuedAt\":\"2027-01-01T00:00:00Z\",\"keys\":" + JSON.writeValueAsString(List.of(entry(online)))
                + "}").getBytes(StandardCharsets.UTF_8)));
        bad.put("an unknown field", signed(p -> p.put("comment", "hello")));
        bad.put("no keys field", signed(p -> p.remove("keys")));
        bad.put("version 0", signed(p -> p.put("version", 0)));
        bad.put("version -1", signed(p -> p.put("version", -1)));
        bad.put("version 1.5", signed(p -> p.put("version", 1.5)));
        bad.put("version as text", signed(p -> p.put("version", "1")));
        bad.put("a version too large", signed(p -> p.put("version", new java.math.BigInteger("1" + "0".repeat(30)))));
        bad.put("issuedAt not a time", signed(p -> p.put("issuedAt", "yesterday")));
        bad.put("issuedAt a number", signed(p -> p.put("issuedAt", 1798761600)));
        bad.put("no keys", signed(p -> p.put("keys", List.of())));
        bad.put("keys not a list", signed(p -> p.put("keys", entry(online))));
        List<Map<String, Object>> many = new ArrayList<>();
        for (int i = 0; i <= KeySet.MAX_KEYS; i++) {
            many.add(entry(SigningKeys.generate()));
        }
        bad.put("too many keys", signed(p -> p.put("keys", many)));
        bad.put("a key listed twice", signed(p -> p.put("keys", List.of(entry(online), entry(online)))));
        bad.put("a key with an unknown field", signedKey(k -> k.put("comment", "x")));
        bad.put("a key without a purpose", signedKey(k -> k.remove("purpose")));
        bad.put("an empty purpose", signedKey(k -> k.put("purpose", "")));
        bad.put("a purpose too long", signedKey(k -> k.put("purpose", "p".repeat(101))));
        bad.put("a kid of another key", signedKey(k -> k.put("kid", SigningKeys.keyId(raw(stranger)))));
        bad.put("a public key of zeros", signedKey(k -> {
            k.put("publicKey", Jws.encode(new byte[32]));
            k.put("kid", SigningKeys.keyId(new byte[32]));
        }));
        bad.put("a public key of 31 bytes", signedKey(k -> k.put("publicKey", Jws.encode(new byte[31]))));
        bad.put("notAfter equal to notBefore", signedKey(k -> k.put("notAfter", T.toString())));
        bad.put("notAfter before notBefore", signedKey(k -> k.put("notAfter", T.minusSeconds(1).toString())));
        bad.put("a key for longer than 90 days", signedKey(k -> k.put("notAfter",
                T.plus(KeySet.MAX_KEY_LIFETIME).plusSeconds(1).toString())));
        bad.put("notBefore not a time", signedKey(k -> k.put("notBefore", "2027-01-01")));
        bad.forEach((why, jws) -> assertThatThrownBy(() -> KeySet.verify(jws, raw(root))).as(why)
                .isInstanceOf(IllegalArgumentException.class));

        // The checks above fail for their own reason: the form they start from is accepted.
        assertThat(KeySet.verify(signed(p -> { }), raw(root)).version()).isEqualTo(1);
        assertThat(KeySet.verify(signedKey(k -> { }), raw(root)).keys()).hasSize(1);
    }

    // ---- Keys and the key file -----------------------------------------------------------------

    @Test
    void publicKeysAreReadOnlyInTheirOneCanonicalForm() {
        byte[] raw = raw(online);
        String text = SigningKeys.encode(raw);
        assertThat(text).hasSize(43);
        assertThat(SigningKeys.decode(text)).isEqualTo(raw);
        assertThat(SigningKeys.keyId(raw)).hasSize(43).isNotEqualTo(text);
        assertThat(SigningKeys.decode(text + "=")).isNull();
        assertThat(SigningKeys.decode(nonCanonical(text))).isNull();
        assertThat(SigningKeys.decode(Jws.encode(new byte[32]))).isNull();   // all zeros
        assertThat(SigningKeys.decode(Jws.encode(new byte[31]))).isNull();
        assertThat(SigningKeys.decode(Jws.encode(new byte[33]))).isNull();
        assertThat(SigningKeys.decode("")).isNull();
        assertThat(SigningKeys.decode(null)).isNull();
    }

    @Test
    void aPrivateKeyIsReadOnlyAsEd25519Pkcs8() throws Exception {
        String pem = SigningKeys.toPem(online.getPrivate());
        assertThat(pem).startsWith("-----BEGIN PRIVATE KEY-----\n").endsWith("-----END PRIVATE KEY-----\n");
        PrivateKey back = SigningKeys.fromPem(pem);
        assertThat(SigningKeys.matches(back, raw(online))).isTrue();
        assertThat(SigningKeys.matches(back, raw(root))).isFalse();

        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        String ecPem = SigningKeys.toPem(ec.generateKeyPair().getPrivate());
        for (String wrong : new String[] {ecPem, "", "-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----",
                pem.replace("PRIVATE KEY", "PUBLIC KEY"), "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----"}) {
            assertThatThrownBy(() -> SigningKeys.fromPem(wrong)).isInstanceOf(IllegalArgumentException.class)
                    .satisfies(e -> assertThat(e.getMessage()).doesNotContain(pemBody(pem)));
        }
    }

    @Test
    void theKeyFileIsWrittenForItsOwnerOnlyAndNeverReplaced() throws Exception {
        Path file = dir.resolve("online.key");
        SigningKeyFile.create(file, online.getPrivate());
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------");
        assertThat(SigningKeys.matches(SigningKeyFile.read(file), raw(online))).isTrue();

        // An existing file is never replaced.
        String before = Files.readString(file);
        assertThatThrownBy(() -> SigningKeyFile.create(file, root.getPrivate()))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("already exists");
        assertThat(Files.readString(file)).isEqualTo(before);

        // A key file others can read or change is refused, and the message says how to fix it.
        for (String open : new String[] {"rw-r-----", "rw----r--", "rw--w----", "rw-----w-", "rwx--x---"}) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(open));
            assertThatThrownBy(() -> SigningKeyFile.read(file)).as(open).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("chmod 600").satisfies(e -> assertThat(e.getMessage())
                            .doesNotContain(pemBody(before)));
        }
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));

        Path garbage = dir.resolve("garbage.key");
        Files.writeString(garbage, "not a key");
        Files.setPosixFilePermissions(garbage, PosixFilePermissions.fromString("rw-------"));
        assertThatThrownBy(() -> SigningKeyFile.read(garbage)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not a PEM private key");
    }

    // ---- Helpers -------------------------------------------------------------------------------

    private static byte[] raw(KeyPair key) {
        return SigningKeys.raw(key.getPublic());
    }

    private static byte[] bytes(Object value) {
        return JSON.writeValueAsBytes(value);
    }

    private static String header(String json) {
        return Jws.encode(json.getBytes(StandardCharsets.UTF_8));
    }

    /** The body of a PEM: what must never appear in a message. */
    private static String pemBody(String pem) {
        return pem.lines().filter(l -> !l.startsWith("-----")).findFirst().orElseThrow();
    }

    /**
     * The same bytes in a non-canonical Base64url form: the last character with unused bits set.
     * Works for texts whose length is not a multiple of 4, as all here are.
     */
    private static String nonCanonical(String text) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int last = alphabet.indexOf(text.charAt(text.length() - 1));
        assertThat(text.length() % 4).isNotZero();
        return text.substring(0, text.length() - 1) + alphabet.charAt(last | 1);
    }

    private Map<String, Object> entry(KeyPair key) {
        return TestSigning.key(key, KeySet.PURPOSE_DEVICE_CONFIG, T, T.plus(Duration.ofDays(30)));
    }

    private Map<String, Object> payload(Consumer<Map<String, Object>> change) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("version", 1);
        p.put("issuedAt", T.toString());
        p.put("keys", List.of(entry(online)));
        change.accept(p);
        return p;
    }

    private String signed(Consumer<Map<String, Object>> change) {
        return TestSigning.signedBy(root, KeySet.TYPE, bytes(payload(change)));
    }

    private String signedKey(Consumer<Map<String, Object>> change) {
        Map<String, Object> k = new LinkedHashMap<>(entry(online));
        change.accept(k);
        return signed(p -> p.put("keys", List.of(k)));
    }
}
