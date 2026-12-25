package com.smartaxus.vpn.cloud.device;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import com.smartaxus.vpn.cloud.common.Hashes;

/**
 * A device's two public keys (D-SVPN-016). Only public keys ever reach the Cloud.
 *
 * <ul>
 * <li>Identity key: Ed25519. The device signs its enrollment and every later request with the
 * private half, which stays on the device.</li>
 * <li>WireGuard key: X25519. It cannot sign, which is why the identity key exists. The enrollment
 * signature covers it, so it is bound to the identity key.</li>
 * </ul>
 *
 * Both travel as standard Base64 of the raw 32 bytes, the form the WireGuard tools use.
 */
public final class DeviceKeys {

    public static final int KEY_BYTES = 32;
    public static final int SIGNATURE_BYTES = 64;

    /** DER header of an Ed25519 SubjectPublicKeyInfo; the raw key follows it. */
    private static final byte[] ED25519_X509_PREFIX = {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private DeviceKeys() {
    }

    /**
     * The 32 bytes of a key sent as Base64, or null if the text is not the one canonical Base64 form
     * of a non-zero 32-byte value. Canonical, so that what the device signed is exactly what is
     * checked.
     */
    public static byte[] decode(String base64) {
        if (base64 == null || base64.length() != 44) {
            return null;
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (raw.length != KEY_BYTES || !Base64.getEncoder().encodeToString(raw).equals(base64)) {
            return null;
        }
        boolean zero = true;
        for (byte b : raw) {
            zero &= b == 0;
        }
        return zero ? null : raw;
    }

    public static String encode(byte[] raw) {
        return Base64.getEncoder().encodeToString(raw);
    }

    /** The ID of an identity key: Base64url, without padding, of its SHA-256. 43 characters. */
    public static String keyId(byte[] identityPublicKey) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Hashes.sha256(identityPublicKey));
    }

    /** True if {@code signature} is the Ed25519 signature of {@code message} by the key. Never throws. */
    public static boolean verify(byte[] identityPublicKey, byte[] message, byte[] signature) {
        if (identityPublicKey == null || identityPublicKey.length != KEY_BYTES || signature == null
                || signature.length != SIGNATURE_BYTES) {
            return false;
        }
        try {
            byte[] encoded = new byte[ED25519_X509_PREFIX.length + KEY_BYTES];
            System.arraycopy(ED25519_X509_PREFIX, 0, encoded, 0, ED25519_X509_PREFIX.length);
            System.arraycopy(identityPublicKey, 0, encoded, ED25519_X509_PREFIX.length, KEY_BYTES);
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }
}
