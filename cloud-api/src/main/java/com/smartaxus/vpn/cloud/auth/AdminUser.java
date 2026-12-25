package com.smartaxus.vpn.cloud.auth;

import java.time.Instant;
import java.util.UUID;

/** A row of admin_users, with whether its tenant is active. Holds a password hash: never serialized or logged. */
record AdminUser(UUID id, UUID tenantId, String email, String passwordHash, boolean mustChangePassword,
        AdminRole role, boolean enabled, byte[] mfaSecret, Instant mfaConfirmedAt, Long mfaLastStep, int sessionEpoch,
        boolean tenantActive) {

    boolean mfaEnabled() {
        return mfaConfirmedAt != null;
    }

    AdminPrincipal principal() {
        return new AdminPrincipal(id, tenantId, role, email);
    }

    @Override
    public String toString() {
        return "AdminUser[id=" + id + ", tenantId=" + tenantId + "]";
    }
}
