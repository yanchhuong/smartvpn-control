package com.smartaxus.vpn.local.registration;

/** Where this server stands with Cloud. The last four are Cloud's own statuses for it. */
public enum RegistrationState {
    NOT_REGISTERED, PENDING, APPROVED, REJECTED, REVOKED;

    /** Rejected and revoked are ends: only a reset, with a new key, leads on. */
    public boolean isFinal() {
        return this == REJECTED || this == REVOKED;
    }

    /** Cloud's statuses only move forward; the database refuses anything else too (V2). */
    public boolean canMoveTo(RegistrationState next) {
        return switch (this) {
            case PENDING -> next == APPROVED || next == REJECTED || next == REVOKED;
            case APPROVED -> next == REVOKED;
            default -> false;
        };
    }
}
