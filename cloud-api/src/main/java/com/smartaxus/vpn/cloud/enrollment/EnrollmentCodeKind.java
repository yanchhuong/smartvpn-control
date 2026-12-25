package com.smartaxus.vpn.cloud.enrollment;

/**
 * What an enrollment code may register. A code of one kind is refused by the other's endpoint, and
 * the database refuses a device or server row that points at a code of the wrong kind.
 */
public enum EnrollmentCodeKind {
    /** A device, at {@code POST /api/device/v1/enroll}. Every code made before Phase 2 is one. */
    DEVICE,
    /** A Local Server, at {@code POST /api/server/v1/register} (D-SVPN-024). */
    SERVER
}
