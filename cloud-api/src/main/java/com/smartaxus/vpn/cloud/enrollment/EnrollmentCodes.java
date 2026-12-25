package com.smartaxus.vpn.cloud.enrollment;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import com.smartaxus.vpn.cloud.common.Hashes;

/**
 * Enrollment codes: 12 characters from an alphabet without look-alikes (no I, L, O, 0, 1), about 59
 * bits, shown as {@code XXXX-XXXX-XXXX}. Only the SHA-256 hash of a code is stored. A plain hash is
 * enough here because a code is random, lives for minutes and works once.
 */
public final class EnrollmentCodes {

    static final String ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    static final int LENGTH = 12;

    private static final SecureRandom RANDOM = new SecureRandom();

    private EnrollmentCodes() {
    }

    /** A new code in its normalized form (no dashes). */
    public static String generate() {
        StringBuilder sb = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) {
            sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return sb.toString();
    }

    /** How a code is shown to the administrator. */
    public static String display(String normalized) {
        return normalized.substring(0, 4) + "-" + normalized.substring(4, 8) + "-" + normalized.substring(8);
    }

    /** The code as typed, without dashes and spaces and in upper case; null if it cannot be a code. */
    public static String normalize(String typed) {
        if (typed == null || typed.length() > 64) {
            return null;
        }
        StringBuilder sb = new StringBuilder(LENGTH);
        for (char c : typed.toCharArray()) {
            if (c == '-' || c == ' ') {
                continue;
            }
            char upper = Character.toUpperCase(c);
            if (ALPHABET.indexOf(upper) < 0 || sb.length() == LENGTH) {
                return null;
            }
            sb.append(upper);
        }
        return sb.length() == LENGTH ? sb.toString() : null;
    }

    public static byte[] hash(String normalized) {
        return Hashes.sha256(normalized.getBytes(StandardCharsets.US_ASCII));
    }
}
