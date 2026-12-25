package com.smartaxus.vpn.cloud.server;

/**
 * Where a Local Server is in its life. It moves only PENDING to APPROVED or REJECTED, and APPROVED
 * to REVOKED; the database refuses any other change (V4).
 */
public enum ServerStatus {
    PENDING, APPROVED, REJECTED, REVOKED
}
