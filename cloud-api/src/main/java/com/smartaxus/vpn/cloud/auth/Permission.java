package com.smartaxus.vpn.cloud.auth;

/**
 * What a console endpoint needs. Every endpoint under /api/v1 declares one with {@link Access};
 * an endpoint that declares none is refused, and a test fails the build.
 */
public enum Permission {
    /** No sign-in needed: signing in itself, and fetching the CSRF token. */
    PUBLIC,
    /** Any signed-in console user, about their own account. */
    SELF,
    DEVICES_READ,
    DEVICES_MANAGE,
    ENROLLMENT_CODES_READ,
    ENROLLMENT_CODES_MANAGE,
    CONNECTIONS_READ,
    CONNECTIONS_MANAGE,
    AUDIT_READ,
    /** The tenant's console users: email, role and sign-in state. Never a password or a secret. */
    CONSOLE_USERS_READ,
    /** Add console users, change their role, disable and enable them, reset their sign-in. */
    CONSOLE_USERS_MANAGE,
    /** The tenant's Local Servers: name, status, key ID and last contact. Never a key. */
    SERVERS_READ,
    /** Approve, reject and revoke the tenant's Local Servers (D-SVPN-022). */
    SERVERS_MANAGE
}
