package com.smartaxus.vpn.cloud.server;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.cloud.auth.AdminPrincipal;
import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.Sql;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * What a tenant's console users do with Local Servers (D-SVPN-022): look at them, approve or reject
 * a pending one, revoke an approved one. Every query is limited to the console user's tenant; a
 * server of another tenant is "not found". Also what a server itself may read about itself.
 */
@Service
public class ServerService {

    private static final String TARGET = "SERVER";

    private static final String SELECT = """
            SELECT id, name, status, identity_key_id, registered_at, decided_at, decided_by, revoked_at, revoked_by,
                   last_seen_at
            FROM servers
            """;

    private static final RowMapper<View> ROW = (rs, n) -> new View(Sql.uuid(rs, "id"), rs.getString("name"),
            ServerStatus.valueOf(rs.getString("status")), rs.getString("identity_key_id"),
            Sql.instant(rs, "registered_at"), Sql.instant(rs, "decided_at"), Sql.uuid(rs, "decided_by"),
            Sql.instant(rs, "revoked_at"), Sql.uuid(rs, "revoked_by"), Sql.instant(rs, "last_seen_at"));

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final TransactionTemplate tx;

    public ServerService(JdbcClient jdbc, AuditLog audit, Clock clock, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.tx = new TransactionTemplate(transactions);
    }

    /** A Local Server as its tenant's console users see it. Its key ID only, never a key. */
    public record View(UUID id, String name, ServerStatus status, String identityKeyId, Instant registeredAt,
            Instant decidedAt, UUID decidedBy, Instant revokedAt, UUID revokedBy, Instant lastSeenAt) {
    }

    /** What a Local Server learns about itself: enough to show its administrator where it stands. */
    public record Status(UUID serverId, UUID tenantId, String name, ServerStatus status) {
    }

    public List<View> list(AdminPrincipal admin, ServerStatus status) {
        return jdbc.sql(SELECT + """
                        WHERE tenant_id = :tenantId AND (CAST(:status AS text) IS NULL OR status = :status)
                        ORDER BY registered_at DESC, id
                        LIMIT 500
                        """)
                .param("tenantId", admin.tenantId())
                .param("status", status == null ? null : status.name())
                .query(ROW).list();
    }

    public View get(AdminPrincipal admin, UUID id) {
        return jdbc.sql(SELECT + "WHERE id = :id AND tenant_id = :tenantId")
                .param("id", id).param("tenantId", admin.tenantId())
                .query(ROW).optional().orElseThrow(ApiException::notFound);
    }

    /** For a pending server too: it asks here whether it has been approved. */
    public Status status(ServerPrincipal server) {
        return jdbc.sql("SELECT id, tenant_id, name, status FROM servers WHERE id = :id AND tenant_id = :tenantId")
                .param("id", server.serverId()).param("tenantId", server.tenantId())
                .query((rs, n) -> new Status(Sql.uuid(rs, "id"), Sql.uuid(rs, "tenant_id"), rs.getString("name"),
                        ServerStatus.valueOf(rs.getString("status"))))
                .single();
    }

    public View approve(AdminPrincipal admin, UUID id) {
        return decide(admin, id, ServerStatus.APPROVED, AuditAction.SERVER_APPROVED);
    }

    public View reject(AdminPrincipal admin, UUID id) {
        return decide(admin, id, ServerStatus.REJECTED, AuditAction.SERVER_REJECTED);
    }

    private View decide(AdminPrincipal admin, UUID id, ServerStatus decision, AuditAction action) {
        return tx.execute(status -> {
            int changed = jdbc.sql("""
                            UPDATE servers SET status = :decision, decided_at = :now, decided_by = :by
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'PENDING'
                            """)
                    .param("decision", decision.name())
                    .param("now", Sql.ts(clock.instant()))
                    .param("by", admin.userId())
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .update();
            if (changed == 0) {
                View current = get(admin, id); // not found, for a server of another tenant too
                audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                        action, TARGET, id, "server_not_pending"));
                throw ApiException.conflict("server_not_pending",
                        "Only a pending Local Server can be approved or rejected. This one is "
                                + current.status().name().toLowerCase() + ".");
            }
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(), action, TARGET, id));
            return get(admin, id);
        });
    }

    /** Revokes an approved server. From this moment its signed requests are refused. */
    public View revoke(AdminPrincipal admin, UUID id) {
        return tx.execute(status -> {
            int changed = jdbc.sql("""
                            UPDATE servers SET status = 'REVOKED', revoked_at = :now, revoked_by = :by
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'APPROVED'
                            """)
                    .param("now", Sql.ts(clock.instant()))
                    .param("by", admin.userId())
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .update();
            if (changed == 0) {
                View current = get(admin, id);
                audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                        AuditAction.SERVER_REVOKED, TARGET, id, "server_not_approved"));
                throw ApiException.conflict("server_not_approved", "Only an approved Local Server can be revoked. "
                        + "This one is " + current.status().name().toLowerCase() + ".");
            }
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                    AuditAction.SERVER_REVOKED, TARGET, id));
            return get(admin, id);
        });
    }
}
