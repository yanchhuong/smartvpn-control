package com.smartaxus.vpn.cloud.server;

import java.util.UUID;

/**
 * The Local Server that signed the current request. {@code tenantId} and {@code status} come from
 * the server's row, read for this request: a server has no session.
 */
public record ServerPrincipal(UUID serverId, UUID tenantId, ServerStatus status) {
}
