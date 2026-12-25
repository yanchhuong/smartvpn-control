package com.smartaxus.vpn.local.auth;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Time-based one-time codes as authenticator apps make them (RFC 6238 with HMAC-SHA-1, 6 digits,
 * 30-second steps). One step of clock drift either way is accepted, and each step's code is
 * accepted once.
 */
public final class Totp {

    public static final int DIGITS = 6;
    public static final long STEP_SECONDS = 30;
    public static final int DRIFT_STEPS = 1;
    public static final int SECRET_BYTES = 20;

    private static final int MODULUS = 1_000_000;

    private Totp() {
    }

    public static long step(Instant t) {
        return Math.floorDiv(t.getEpochSecond(), STEP_SECONDS);
    }

    public static String code(byte[] secret, long step) {
        byte[] counter = new byte[8];
        for (int i = 7; i >= 0; i--) {
            counter[i] = (byte) step;
            step >>>= 8;
        }
        byte[] hash;
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            hash = mac.doFinal(counter);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA-1 is not available", e);
        }
        int offset = hash[hash.length - 1] & 0x0f;
        int binary = ((hash[offset] & 0x7f) << 24) | ((hash[offset + 1] & 0xff) << 16)
                | ((hash[offset + 2] & 0xff) << 8) | (hash[offset + 3] & 0xff);
        return String.format("%0" + DIGITS + "d", binary % MODULUS);
    }

    public sealed interface Match {

        /** The code is right for {@code step}, which was not used before. */
        record Accepted(long step) implements Match {
        }

        /** The code is right, but its step was used already. */
        record Reused() implements Match {
        }

        record Wrong() implements Match {
        }
    }

    /** @param lastStep the last step accepted for this secret, or null */
    public static Match match(byte[] secret, String code, Instant now, Long lastStep) {
        if (code == null || code.length() != DIGITS || !code.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return new Match.Wrong();
        }
        byte[] given = code.getBytes(StandardCharsets.US_ASCII);
        long current = step(now);
        boolean reused = false;
        Long accepted = null;
        for (long s = current - DRIFT_STEPS; s <= current + DRIFT_STEPS; s++) {
            // Every step is computed and compared in constant time, whatever matched before.
            boolean same = MessageDigest.isEqual(given, code(secret, s).getBytes(StandardCharsets.US_ASCII));
            if (same && (lastStep == null || s > lastStep)) {
                if (accepted == null) {
                    accepted = s;
                }
            } else if (same) {
                reused = true;
            }
        }
        if (accepted != null) {
            return new Match.Accepted(accepted);
        }
        return reused ? new Match.Reused() : new Match.Wrong();
    }
}
