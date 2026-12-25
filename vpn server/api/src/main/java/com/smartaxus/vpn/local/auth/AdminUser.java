package com.smartaxus.vpn.local.auth;

import java.time.Instant;
import java.util.UUID;

/** A row of admin_users: one local user. Holds a password hash: never serialized or logged. */
record AdminUser(UUID id, String email, String passwordHash, boolean mustChangePassword, AdminRole role,
        boolean enabled, byte[] mfaSecret, Instant mfaConfirmedAt, Long mfaLastStep, int sessionEpoch) {

    boolean mfaEnabled() {
        return mfaConfirmedAt != null;
    }

    AdminPrincipal principal() {
        return new AdminPrincipal(id, role, email);
    }

    @Override
    public String toString() {
        return "AdminUser[id=" + id + "]";
    }
}
