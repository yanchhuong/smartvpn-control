package com.smartaxus.vpn.local.auth;

import java.util.EnumSet;
import java.util.Set;

/**
 * A local user's role on this Local Server (D-SVPN-023). The names mean what they mean in Smart Axus
 * Cloud's console (D-SVPN-020), applied to the Local Server's pages; the accounts themselves are
 * separate from Cloud's.
 *
 * <p>Managing who may use the dashboard (OWNER) is kept apart from managing the server (ADMIN), and
 * reading the audit log (AUDITOR) from changing anything.
 */
public enum AdminRole {
    /** Everything an administrator may do, and also adds local users, changes their role, disables them and resets their sign-in. */
    OWNER(EnumSet.of(Permission.SELF, Permission.SERVER_READ, Permission.SERVER_MANAGE, Permission.DEVICES_READ,
            Permission.AUDIT_READ, Permission.LOCAL_USERS_READ, Permission.LOCAL_USERS_MANAGE)),
    /** Manages this server (registration with Cloud, later the gateway), and reads its devices, audit log and local users. */
    ADMIN(EnumSet.of(Permission.SELF, Permission.SERVER_READ, Permission.SERVER_MANAGE, Permission.DEVICES_READ,
            Permission.AUDIT_READ, Permission.LOCAL_USERS_READ)),
    /** Reads everything a viewer reads, plus the audit log and the local users. Changes nothing. */
    AUDITOR(EnumSet.of(Permission.SELF, Permission.SERVER_READ, Permission.DEVICES_READ, Permission.AUDIT_READ,
            Permission.LOCAL_USERS_READ)),
    /** Reads this server's status and the device list. Changes nothing. */
    VIEWER(EnumSet.of(Permission.SELF, Permission.SERVER_READ, Permission.DEVICES_READ));

    private final Set<Permission> permissions;

    AdminRole(Set<Permission> permissions) {
        this.permissions = permissions;
    }

    public boolean allows(Permission permission) {
        return permissions.contains(permission);
    }
}
