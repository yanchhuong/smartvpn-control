package com.smartaxus.vpn.local.auth;

/**
 * What a dashboard endpoint needs. Every endpoint under /api/v1 declares one with {@link Access};
 * an endpoint that declares none is refused, and a test fails the build.
 */
public enum Permission {
    /** No sign-in needed: signing in itself, and fetching the CSRF token. */
    PUBLIC,
    /** Any signed-in local user, about their own account. */
    SELF,
    /** This server's registration with Cloud and its status. */
    SERVER_READ,
    /** Register this server with Cloud, check its status now, reset a rejected or revoked registration; later, the gateway. */
    SERVER_MANAGE,
    /** The company's device list, as Cloud sends it (slice 2.2): devices, connections and the list's state. */
    DEVICES_READ,
    AUDIT_READ,
    /** The local users: email, role and sign-in state. Never a password or a secret. */
    LOCAL_USERS_READ,
    /** Add local users, change their role, disable and enable them, reset their sign-in. */
    LOCAL_USERS_MANAGE
}
