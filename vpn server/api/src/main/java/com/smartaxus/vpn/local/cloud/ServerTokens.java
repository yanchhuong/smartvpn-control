package com.smartaxus.vpn.local.cloud;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import tools.jackson.databind.json.JsonMapper;

/**
 * The token this Local Server signs for each request to Cloud (D-SVPN-024): a compact JWS with
 * EdDSA (RFC 7515, RFC 8037), made by hand so the server needs no extra library. Cloud checks it in
 * ServerTokenVerifier; the fields are listed in the slice 2.1 contract.
 */
public final class ServerTokens {

    public static final String TYPE = "svpn-server+jwt";
    public static final String AUDIENCE = "smartvpn-server-api";
    /** How long a token is valid. Cloud allows at most 5 minutes. */
    static final Duration LIFETIME = Duration.ofMinutes(2);

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private ServerTokens() {
    }

    /** A token for one request: this method, this path, now. */
    public static String forRequest(IdentityKey key, String method, String path, Instant now) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "EdDSA");
        header.put("typ", TYPE);
        header.put("kid", key.keyId());
        long issued = now.getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", key.keyId());
        claims.put("aud", AUDIENCE);
        claims.put("iat", issued);
        claims.put("exp", issued + LIFETIME.toSeconds());
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("htm", method);
        claims.put("htu", path);
        String signingInput = B64URL.encodeToString(JSON.writeValueAsBytes(header)) + "."
                + B64URL.encodeToString(JSON.writeValueAsBytes(claims));
        byte[] signature = key.sign(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + B64URL.encodeToString(signature);
    }
}
