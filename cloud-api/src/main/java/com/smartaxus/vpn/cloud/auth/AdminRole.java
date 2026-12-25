package com.smartaxus.vpn.cloud.auth;

import java.util.EnumSet;
import java.util.Set;

/**
 * A console user's role inside their tenant (D-SVPN-020). A role never reaches another tenant.
 *
 * <p>Managing who may use the console (OWNER) is kept apart from managing the network (ADMIN), and
 * reading the audit log (AUDITOR) from changing anything.
 */
public enum AdminRole {
    /** Everything an administrator may do, and also adds console users, changes their role, disables them and resets their sign-in. */
    OWNER(EnumSet.of(Permission.SELF, Permission.DEVICES_READ, Permission.DEVICES_MANAGE,
            Permission.ENROLLMENT_CODES_READ, Permission.ENROLLMENT_CODES_MANAGE, Permission.CONNECTIONS_READ,
            Permission.CONNECTIONS_MANAGE, Permission.AUDIT_READ, Permission.CONSOLE_USERS_READ,
            Permission.CONSOLE_USERS_MANAGE, Permission.SERVERS_READ, Permission.SERVERS_MANAGE)),
    /** Manages the tenant's devices, Local Servers, enrollment codes and connections, and reads its audit log and console users. */
    ADMIN(EnumSet.of(Permission.SELF, Permission.DEVICES_READ, Permission.DEVICES_MANAGE,
            Permission.ENROLLMENT_CODES_READ, Permission.ENROLLMENT_CODES_MANAGE, Permission.CONNECTIONS_READ,
            Permission.CONNECTIONS_MANAGE, Permission.AUDIT_READ, Permission.CONSOLE_USERS_READ,
            Permission.SERVERS_READ, Permission.SERVERS_MANAGE)),
    /** Reads everything a viewer reads, plus the audit log and the console users. Changes nothing. */
    AUDITOR(EnumSet.of(Permission.SELF, Permission.DEVICES_READ, Permission.ENROLLMENT_CODES_READ,
            Permission.CONNECTIONS_READ, Permission.AUDIT_READ, Permission.CONSOLE_USERS_READ,
            Permission.SERVERS_READ)),
    /** Reads devices, Local Servers, enrollment codes (never the codes themselves) and connections. Changes nothing. */
    VIEWER(EnumSet.of(Permission.SELF, Permission.DEVICES_READ, Permission.ENROLLMENT_CODES_READ,
            Permission.CONNECTIONS_READ, Permission.SERVERS_READ));

    private final Set<Permission> permissions;

    AdminRole(Set<Permission> permissions) {
        this.permissions = permissions;
    }

    public boolean allows(Permission permission) {
        return permissions.contains(permission);
    }
}
