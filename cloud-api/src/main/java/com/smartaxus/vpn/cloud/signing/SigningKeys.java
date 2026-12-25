package com.smartaxus.vpn.cloud.signing;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

import com.smartaxus.vpn.cloud.common.Hashes;
import com.smartaxus.vpn.cloud.device.DeviceKeys;

/**
 * Ed25519 keys of Smart Axus Cloud's signing chain (D-SVPN-019): the offline root, and the online keys
 * that sign device configurations. Public keys travel as Base64url without padding of the raw 32
 * bytes; a key's ID is Base64url without padding of the SHA-256 of those bytes, as for device
 * identity keys.
 */
public final class SigningKeys {

    /** DER header of an Ed25519 PKCS#8 private key (RFC 8410); the 32-byte seed follows it. */
    private static final byte[] PKCS8_PREFIX = {
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
    private static final String PEM_BEGIN = "-----BEGIN PRIVATE KEY-----";
    private static final String PEM_END = "-----END PRIVATE KEY-----";

    private SigningKeys() {
    }

    public static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("This Java has no Ed25519", e);
        }
    }

    /** The raw 32 bytes of an Ed25519 public key: the end of its standard encoding. */
    public static byte[] raw(PublicKey key) {
        byte[] encoded = key.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - DeviceKeys.KEY_BYTES, encoded.length);
    }

    public static String encode(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    /**
     * The 32 bytes of a public key given as Base64url without padding, or null if the text is not the
     * one canonical form of a non-zero 32-byte value.
     */
    public static byte[] decode(String base64url) {
        byte[] raw = Jws.decodeStrict(base64url);
        if (raw == null || raw.length != DeviceKeys.KEY_BYTES) {
            return null;
        }
        for (byte b : raw) {
            if (b != 0) {
                return raw;
            }
        }
        return null;
    }

    public static String keyId(byte[] rawPublicKey) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Hashes.sha256(rawPublicKey));
    }

    public static byte[] sign(PrivateKey key, byte[] message) {
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(key);
            signer.update(message);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not sign", e);
        }
    }

    /** True if the private key belongs to the raw public key: it signs, and the public key verifies. */
    public static boolean matches(PrivateKey key, byte[] rawPublicKey) {
        byte[] probe = "smartvpn/signing-key-check".getBytes(StandardCharsets.US_ASCII);
        return DeviceKeys.verify(rawPublicKey, probe, sign(key, probe));
    }

    /** The private key as PKCS#8 PEM, the form openssl and most tools read. */
    public static String toPem(PrivateKey key) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(key.getEncoded());
        return PEM_BEGIN + "\n" + body + "\n" + PEM_END + "\n";
    }

    /** Reads an Ed25519 PKCS#8 PEM private key. Anything else is refused. */
    public static PrivateKey fromPem(String pem) {
        String text = pem == null ? "" : pem.strip();
        if (!text.startsWith(PEM_BEGIN) || !text.endsWith(PEM_END)) {
            throw new IllegalArgumentException("not a PEM private key (-----BEGIN PRIVATE KEY-----)");
        }
        String body = text.substring(PEM_BEGIN.length(), text.length() - PEM_END.length()).replaceAll("\\s", "");
        byte[] der;
        try {
            der = Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the PEM body is not Base64");
        }
        try {
            if (der.length != PKCS8_PREFIX.length + DeviceKeys.KEY_BYTES
                    || !Arrays.equals(der, 0, PKCS8_PREFIX.length, PKCS8_PREFIX, 0, PKCS8_PREFIX.length)) {
                throw new IllegalArgumentException("not an Ed25519 private key");
            }
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("not an Ed25519 private key");
        } finally {
            Arrays.fill(der, (byte) 0);
        }
    }
}
