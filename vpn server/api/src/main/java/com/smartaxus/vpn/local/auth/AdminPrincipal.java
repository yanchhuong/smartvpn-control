package com.smartaxus.vpn.local.auth;

import java.io.Serializable;
import java.util.UUID;

/** The signed-in local user, as their row was at sign-in. SessionGuardFilter re-checks it on every request. */
public record AdminPrincipal(UUID userId, AdminRole role, String email) implements Serializable {
}
