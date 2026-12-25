package com.smartaxus.vpn.cloud.signing;

import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The list of Smart Axus Cloud's online signing keys, signed by the offline root key (D-SVPN-019).
 * Devices trust the root, built into the Go Engine, and through this list the online keys. Cloud
 * serves the list exactly as the operator installed it, with every configuration.
 *
 * <pre>
 * header  {"alg":"EdDSA","typ":"svpn-keyset+jws","kid":ROOT_KEY_ID}
 * payload {"version":N,"issuedAt":TIME,
 *          "keys":[{"kid":ID,"purpose":"device-config","publicKey":KEY,"notBefore":TIME,"notAfter":TIME}]}
 * </pre>
 *
 * Unknown fields are refused. A key with a purpose this version does not know is kept but never used,
 * so a later purpose does not break older readers.
 */
public record KeySet(long version, Instant issuedAt, List<Key> keys, String jws) {

    public static final String TYPE = "svpn-keyset+jws";
    public static final String PURPOSE_DEVICE_CONFIG = "device-config";
    /** Local Server snapshots: the tenant's device list (Phase 2 slice 2.2, D-SVPN-025). */
    public static final String PURPOSE_SERVER_SNAPSHOT = "server-snapshot";
    public static final Duration MAX_KEY_LIFETIME = Duration.ofDays(90);
    public static final int MAX_KEYS = 16;

    /** Refuses a field given twice, which another reader might take differently. */
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final Set<String> TOP = Set.of("issuedAt", "keys", "version");
    private static final Set<String> KEY = Set.of("kid", "notAfter", "notBefore", "publicKey", "purpose");

    /** An online key: public only. */
    public record Key(String keyId, String purpose, byte[] publicKey, Instant notBefore, Instant notAfter) {

        public boolean validAt(Instant t) {
            return !t.isBefore(notBefore) && t.isBefore(notAfter);
        }
    }

    /**
     * Checks that {@code jws} is a key set signed by the root key {@code rootPublicKey} and reads it.
     * Throws IllegalArgumentException with the reason otherwise.
     */
    public static KeySet verify(String jws, byte[] rootPublicKey) {
        Jws.Parsed parsed;
        try {
            parsed = Jws.parse(jws == null ? null : jws.strip());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("The key set is not a valid JWS: " + e.getMessage());
        }
        if (!TYPE.equals(parsed.type())) {
            throw new IllegalArgumentException("The key set has type " + parsed.type() + ", not " + TYPE);
        }
        if (!SigningKeys.keyId(rootPublicKey).equals(parsed.keyId())) {
            throw new IllegalArgumentException("The key set is signed by key " + parsed.keyId()
                    + ", not by the configured root key " + SigningKeys.keyId(rootPublicKey));
        }
        if (!Jws.verify(parsed, rootPublicKey)) {
            throw new IllegalArgumentException("The key set's signature does not verify with the root key");
        }
        JsonNode p;
        try {
            p = JSON.readTree(parsed.payload());
        } catch (JacksonException e) {
            throw new IllegalArgumentException("The key set's payload is not JSON");
        }
        exactly(p, TOP, "the key set");
        JsonNode v = p.get("version");
        if (!v.isIntegralNumber() || !v.canConvertToLong() || v.asLong() < 1) {
            throw new IllegalArgumentException("The key set's version must be a whole number from 1");
        }
        Instant issuedAt = time(p.get("issuedAt"), "issuedAt");
        JsonNode list = p.get("keys");
        if (!list.isArray() || list.isEmpty() || list.size() > MAX_KEYS) {
            throw new IllegalArgumentException("The key set must list 1 to " + MAX_KEYS + " keys");
        }
        List<Key> keys = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode k : list) {
            exactly(k, KEY, "a key in the key set");
            String kid = text(k.get("kid"), "kid");
            String purpose = text(k.get("purpose"), "purpose");
            byte[] raw = SigningKeys.decode(text(k.get("publicKey"), "publicKey"));
            if (raw == null) {
                throw new IllegalArgumentException("Key " + kid + ": publicKey is not 32 bytes of Base64url");
            }
            if (!SigningKeys.keyId(raw).equals(kid)) {
                throw new IllegalArgumentException("Key " + kid + ": the kid does not match the public key");
            }
            if (!ids.add(kid)) {
                throw new IllegalArgumentException("Key " + kid + " is listed twice");
            }
            Instant notBefore = time(k.get("notBefore"), "notBefore");
            Instant notAfter = time(k.get("notAfter"), "notAfter");
            if (!notAfter.isAfter(notBefore) || Duration.between(notBefore, notAfter).compareTo(MAX_KEY_LIFETIME) > 0) {
                throw new IllegalArgumentException("Key " + kid + ": notAfter must be after notBefore, at most "
                        + MAX_KEY_LIFETIME.toDays() + " days later");
            }
            keys.add(new Key(kid, purpose, raw, notBefore, notAfter));
        }
        return new KeySet(v.asLong(), issuedAt, List.copyOf(keys), jws.strip());
    }

    private static void exactly(JsonNode node, Set<String> fields, String what) {
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException(capitalize(what) + " is not a JSON object");
        }
        Set<String> names = new TreeSet<>();
        node.properties().forEach(e -> names.add(e.getKey()));
        if (!names.equals(fields)) {
            throw new IllegalArgumentException(capitalize(what) + " must have exactly the fields " + new TreeSet<>(fields)
                    + "; it has " + names);
        }
    }

    private static String text(JsonNode node, String name) {
        if (node == null || !node.isString() || node.asString().isEmpty() || node.asString().length() > 100) {
            throw new IllegalArgumentException("The key set's " + name + " must be a short string");
        }
        return node.asString();
    }

    private static Instant time(JsonNode node, String name) {
        try {
            return Instant.parse(text(node, name));
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("The key set's " + name + " is not a time such as 2027-01-01T00:00:00Z");
        }
    }

    private static String capitalize(String s) {
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
