package com.smartaxus.vpn.cloud.auth;

import java.io.Serializable;
import java.util.UUID;

/**
 * The signed-in console user. {@code tenantId} comes from the user's row at sign-in, never from a
 * request, and every query the console API runs is limited to it.
 */
public record AdminPrincipal(UUID userId, UUID tenantId, AdminRole role, String email) implements Serializable {
}
