package com.smartaxus.vpn.cloud.support;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.smartaxus.vpn.cloud.device.DeviceEnrollmentService;
import com.smartaxus.vpn.cloud.device.DeviceKeys;
import com.smartaxus.vpn.cloud.device.DeviceTokenVerifier;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodes;

/**
 * A device, as the Cloud sees one: it makes its own keys, keeps the private halves, and sends only
 * public keys and signatures. The WireGuard private key is thrown away at once here, because the
 * Cloud never needs it and these tests never build a tunnel.
 */
public final class TestDevice {

    public static final String AUDIENCE = "smartvpn-device-api";

    public final String name;
    public final KeyPair identity;
    public final String address = randomAddress();
    private final byte[] identityPublicKey;
    private final byte[] wireguardPublicKey;
    public UUID deviceId;

    public TestDevice(String name) {
        this.name = name;
        this.identity = newKeyPair("Ed25519");
        this.identityPublicKey = raw(identity);
        this.wireguardPublicKey = raw(newKeyPair("X25519"));
    }

    public static KeyPair newKeyPair(String algorithm) {
        try {
            return KeyPairGenerator.getInstance(algorithm).generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The raw 32-byte public key: the end of its standard encoding. */
    private static byte[] raw(KeyPair pair) {
        byte[] encoded = pair.getPublic().getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - DeviceKeys.KEY_BYTES, encoded.length);
    }

    public static String randomAddress() {
        UUID u = UUID.randomUUID();
        return "10." + (u.getLeastSignificantBits() & 0xff) + "." + ((u.getLeastSignificantBits() >> 8) & 0xff) + "."
                + ((u.getLeastSignificantBits() >> 16) & 0xff);
    }

    public String identityPublicKey() {
        return DeviceKeys.encode(identityPublicKey);
    }

    public String wireguardPublicKey() {
        return DeviceKeys.encode(wireguardPublicKey);
    }

    public String keyId() {
        return DeviceKeys.keyId(identityPublicKey);
    }

    /** A correct enrollment request body for {@code code} at {@code now}. */
    public Map<String, Object> enrollBody(String code, Instant now) {
        String timestamp = now.toString();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("deviceName", name);
        body.put("identityPublicKey", identityPublicKey());
        body.put("wireguardPublicKey", wireguardPublicKey());
        body.put("timestamp", timestamp);
        body.put("proof", sign(DeviceEnrollmentService.proofMessage(EnrollmentCodes.normalize(code),
                identityPublicKey(), wireguardPublicKey(), name, timestamp), identity));
        return body;
    }

    /** Ed25519 signature, Base64url without padding. */
    public static String sign(String message, KeyPair keys) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(signBytes(message.getBytes(StandardCharsets.UTF_8), keys));
    }

    private static byte[] signBytes(byte[] message, KeyPair keys) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(keys.getPrivate());
            s.update(message);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A valid token for one request. */
    public String token(String method, String path, Instant now) {
        return token(claims(method, path, now).build());
    }

    public JWTClaimsSet.Builder claims(String method, String path, Instant now) {
        return new JWTClaimsSet.Builder()
                .subject(keyId())
                .audience(AUDIENCE)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(2))))
                .jwtID(UUID.randomUUID().toString())
                .claim("htm", method)
                .claim("htu", path);
    }

    public String token(JWTClaimsSet claims) {
        return token(claims, identity, keyId(), DeviceTokenVerifier.TOKEN_TYPE, "EdDSA");
    }

    /** Any header and any signing key, to test what the server refuses. */
    public static String token(JWTClaimsSet claims, KeyPair signingKeys, String keyId, String type, String alg) {
        JWSHeader.Builder header = new JWSHeader.Builder(new JWSAlgorithm(alg)).keyID(keyId);
        if (type != null) {
            header.type(new JOSEObjectType(type));
        }
        String signingInput = header.build().toBase64URL() + "." + claims.toPayload().toBase64URL();
        byte[] signature = signBytes(signingInput.getBytes(StandardCharsets.US_ASCII), signingKeys);
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
    }
}
