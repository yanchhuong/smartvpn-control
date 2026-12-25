package com.smartaxus.vpn.local.audit;

/**
 * What happened on this Local Server. The operator commands write LOCAL_USER_CREATED (create-owner)
 * and LOCAL_USER_SIGN_IN_RESET (reset-user) with actor type OPERATOR.
 */
public enum AuditAction {
    LOGIN,
    LOGOUT,
    PASSWORD_CHANGED,
    MFA_ENABLED,
    LOCAL_USER_CREATED,
    LOCAL_USER_ROLE_CHANGED,
    LOCAL_USER_DISABLED,
    LOCAL_USER_ENABLED,
    LOCAL_USER_SIGN_IN_RESET,
    /** This server's identity key was made: at first start, or by a reset. */
    IDENTITY_CREATED,
    REGISTRATION_REQUESTED,
    /** Cloud's status for this server changed, as seen by the regular check. */
    REGISTRATION_STATUS_CHANGED,
    REGISTRATION_RESET,
    /** Cloud sent a key set or device list that did not verify (slice 2.2); recorded once per reason in a row. */
    DEVICE_LIST_REFUSED,
    /** The saved device list stopped counting as current: past its time, or this server is no longer approved. */
    DEVICE_LIST_NOT_CURRENT
}
