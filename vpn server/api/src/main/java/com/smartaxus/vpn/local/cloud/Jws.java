package com.smartaxus.vpn.local.cloud;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;
import java.util.TreeSet;

import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads what Smart Axus Cloud signs: JSON Web Signature (RFC 7515), compact form, with EdDSA over
 * Ed25519 (RFC 8037), as in Cloud's {@code signing.Jws} (D-SVPN-019). Reading only: this server
 * never signs in this format.
 *
 * <p>Deliberately narrow. The header is exactly {@code alg} EdDSA, {@code typ} and {@code kid}, and
 * anything else in it (such as {@code crit} or an embedded key) is refused. Every part is Base64url
 * without padding, in its one canonical form. The signature covers the exact bytes received, so the
 * signature is checked before the payload is read.
 */
public final class Jws {

    /** The longest JWS read: a snapshot page's whole answer is under 1 MiB (slice 2.2). */
    public static final int MAX_CHARS = 1024 * 1024;
    static final int SIGNATURE_BYTES = 64;

    /** Refuses a field given twice, which another reader might take differently. */
    static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final Set<String> HEADER_FIELDS = Set.of("alg", "kid", "typ");

    private Jws() {
    }

    /** A JWS split into its parts; its signature is not checked yet. */
    public record Parsed(String type, String keyId, byte[] payload, byte[] signingInput, byte[] signature) {
    }

    /** Splits and checks the form of a JWS. Throws IllegalArgumentException with the reason. */
    public static Parsed parse(String compact) {
        if (compact == null || compact.isEmpty() || compact.length() > MAX_CHARS) {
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
        if (signature.length != SIGNATURE_BYTES) {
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
        return rawPublicKey != null && rawPublicKey.length == IdentityKey.KEY_BYTES
                && IdentityKey.verify(rawPublicKey, jws.signingInput(), jws.signature());
    }

    /** Base64url without padding, in its one canonical form; null otherwise. */
    public static byte[] decodeStrict(String text) {
        if (text == null || text.isEmpty() || text.indexOf('=') >= 0) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text) ? bytes : null;
    }
}
