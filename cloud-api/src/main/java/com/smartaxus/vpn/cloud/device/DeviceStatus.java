package com.smartaxus.vpn.cloud.device;

/**
 * A device moves only PENDING to APPROVED or REJECTED, and APPROVED to REVOKED. The database
 * enforces it. A rejected or revoked device enrolls again as a new device, with new keys.
 */
public enum DeviceStatus {
    /** Enrolled, waiting for an administrator. Gets no configuration. */
    PENDING,
    APPROVED,
    REJECTED,
    REVOKED
}
