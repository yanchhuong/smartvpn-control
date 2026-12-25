package com.smartaxus.vpn.cloud.signing;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.smartaxus.vpn.cloud.device.DeviceKeys;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * JSON Web Signature (RFC 7515), compact form, with EdDSA over Ed25519 (RFC 8037): the format of
 * Smart Axus Cloud's key sets and device configurations (D-SVPN-019).
 *
 * <p>Deliberately narrow. The header is exactly {@code alg} EdDSA, {@code typ} and {@code kid}, and
 * anything else in it (such as {@code crit} or an embedded key) is refused. Every part is Base64url
 * without padding, in its one canonical form. The signature covers the exact bytes sent, so a reader
 * checks the signature before it parses the payload.
 */
public final class Jws {

    /** The longest JWS accepted. A configuration with 256 peers is well under it. */
    public static final int MAX_CHARS = 512 * 1024;
    /** A Local Server snapshot page: its whole answer stays under 1 MiB (slice 2.2), so the page does too. */
    public static final int MAX_SNAPSHOT_PAGE_CHARS = 1024 * 1024;

    /** Refuses a field given twice, which another reader might take differently. */
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final Set<String> HEADER_FIELDS = Set.of("alg", "kid", "typ");

    private Jws() {
    }

    /** A JWS split into its parts; its signature is not checked yet. */
    public record Parsed(String type, String keyId, byte[] payload, byte[] signingInput, byte[] signature) {
    }

    /** Signs {@code payload} with an Ed25519 key. */
    public static String sign(String type, String keyId, byte[] payload, PrivateKey key) {
        // A fixed order, so the same inputs always give the same header bytes.
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("alg", "EdDSA");
        fields.put("typ", type);
        fields.put("kid", keyId);
        String header = JSON.writeValueAsString(fields);
        String input = encode(header.getBytes(StandardCharsets.UTF_8)) + "." + encode(payload);
        byte[] signature = SigningKeys.sign(key, input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + encode(signature);
    }

    /** Splits and checks the form of a JWS. Throws IllegalArgumentException with the reason. */
    public static Parsed parse(String compact) {
        return parse(compact, MAX_CHARS);
    }

    /**
     * As {@link #parse(String)}, for a reader that allows a longer JWS: a Local Server snapshot page
     * may be up to {@link #MAX_SNAPSHOT_PAGE_CHARS}.
     */
    public static Parsed parse(String compact, int maxChars) {
        if (compact == null || compact.isEmpty() || compact.length() > maxChars) {
            throw new IllegalArgumentException("empty or too long");
        }
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("not three parts");
        }
        byte[] header = decodeStrict(parts[0]);
        byte[] payload = decodeStrict(parts[1]);
        byte[] signature = decodeStrict(parts[2]);
        if (header == null || payload == null || signature == null) {
            throw new IllegalArgumentException("a part is not canonical Base64url");
        }
        if (signature.length != DeviceKeys.SIGNATURE_BYTES) {
            throw new IllegalArgumentException("the signature is not 64 bytes");
        }
        JsonNode h;
        try {
            h = JSON.readTree(header);
        } catch (JacksonException e) {
            throw new IllegalArgumentException("the header is not JSON");
        }
        if (h == null || !h.isObject()) {
            throw new IllegalArgumentException("the header is not a JSON object");
        }
        Set<String> names = new TreeSet<>();
        h.properties().forEach(e -> names.add(e.getKey()));
        if (!names.equals(HEADER_FIELDS)) {
            throw new IllegalArgumentException("the header must have exactly alg, typ and kid");
        }
        if (!h.get("alg").isString() || !"EdDSA".equals(h.get("alg").asString())
                || !h.get("typ").isString() || !h.get("kid").isString()) {
            throw new IllegalArgumentException("the header is not EdDSA with a type and key ID");
        }
        byte[] input = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        return new Parsed(h.get("typ").asString(), h.get("kid").asString(), payload, input, signature);
    }

    /** True if the JWS was signed by the raw Ed25519 public key. Never throws. */
    public static boolean verify(Parsed jws, byte[] rawPublicKey) {
        return DeviceKeys.verify(rawPublicKey, jws.signingInput(), jws.signature());
    }

    static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Base64url without padding, in its one canonical form; null otherwise. */
    static byte[] decodeStrict(String text) {
        if (text == null || text.isEmpty() || text.indexOf('=') >= 0) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return encode(bytes).equals(text) ? bytes : null;
    }
}
