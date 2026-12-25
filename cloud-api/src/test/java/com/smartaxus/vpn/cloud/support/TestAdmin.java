package com.smartaxus.vpn.cloud.support;

import java.util.UUID;

/**
 * A console user made for a test, after first sign-in: own password, two-step sign-in set up.
 *
 * @param mfaSecret the one-time-code secret, as the user's authenticator app would hold it
 * @param session the session the setup was done in, still signed in
 */
public record TestAdmin(UUID tenantId, UUID userId, String email, String password, byte[] mfaSecret,
        ConsoleSession session) {
}
