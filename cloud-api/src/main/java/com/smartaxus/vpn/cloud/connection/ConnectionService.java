package com.smartaxus.vpn.cloud.connection;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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
 * Connections: which two approved devices of a tenant may be each other's VPN peer. Deny by
 * default: a device with no connection gets no peers. Both devices must belong to the
 * administrator's tenant, which the database enforces too.
 */
@Service
public class ConnectionService {

    private static final String TARGET = "CONNECTION";

    private static final String SELECT = """
            SELECT id, device_a_id, device_b_id, status, created_at, created_by, removed_at, removed_by
            FROM connections
            """;

    private static final RowMapper<View> ROW = (rs, n) -> new View(Sql.uuid(rs, "id"), Sql.uuid(rs, "device_a_id"),
            Sql.uuid(rs, "device_b_id"), rs.getString("status"), Sql.instant(rs, "created_at"),
            Sql.uuid(rs, "created_by"), Sql.instant(rs, "removed_at"), Sql.uuid(rs, "removed_by"));

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final TransactionTemplate tx;

    public ConnectionService(JdbcClient jdbc, AuditLog audit, Clock clock, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.tx = new TransactionTemplate(transactions);
    }

    public record View(UUID id, UUID deviceAId, UUID deviceBId, String status, Instant createdAt, UUID createdBy,
            Instant removedAt, UUID removedBy) {
    }

    public View create(AdminPrincipal admin, UUID first, UUID second) {
        if (first == null || second == null) {
            throw ApiException.badRequest("validation_failed", "Two device IDs are required.");
        }
        if (first.equals(second)) {
            throw ApiException.badRequest("same_device", "A connection needs two different devices.");
        }
        return tx.execute(status -> {
            // Locks both rows until this transaction ends, so neither can be revoked in between.
            List<String> statuses = jdbc.sql("""
                            SELECT status FROM devices
                            WHERE tenant_id = :tenantId AND id IN (:first, :second)
                            FOR SHARE
                            """)
                    .param("tenantId", admin.tenantId()).param("first", first).param("second", second)
                    .query(String.class).list();
            if (statuses.size() != 2) {
                throw ApiException.notFound(); // the same answer whichever device is missing or foreign
            }
            if (!statuses.stream().allMatch("APPROVED"::equals)) {
                throw ApiException.conflict("device_not_approved", "Both devices must be approved.");
            }
            UUID id = jdbc.sql("""
                            INSERT INTO connections (tenant_id, device_a_id, device_b_id, created_by, created_at)
                            VALUES (:tenantId, LEAST(:first, :second), GREATEST(:first, :second), :by, :now)
                            ON CONFLICT (device_a_id, device_b_id) WHERE status = 'ACTIVE' DO NOTHING
                            RETURNING id
                            """)
                    .param("tenantId", admin.tenantId())
                    .param("first", first)
                    .param("second", second)
                    .param("by", admin.userId())
                    .param("now", Sql.ts(clock.instant()))
                    .query(UUID.class).optional()
                    .orElseThrow(() -> ApiException.conflict("connection_exists",
                            "These two devices are already connected."));
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                            AuditAction.CONNECTION_CREATED, TARGET, id)
                    .with(Map.of("deviceA", first.toString(), "deviceB", second.toString())));
            return get(admin, id);
        });
    }

    public List<View> list(AdminPrincipal admin) {
        return jdbc.sql(SELECT + "WHERE tenant_id = :tenantId ORDER BY created_at DESC, id LIMIT 500")
                .param("tenantId", admin.tenantId())
                .query(ROW).list();
    }

    public View remove(AdminPrincipal admin, UUID id) {
        return tx.execute(status -> {
            int changed = jdbc.sql("""
                            UPDATE connections SET status = 'REMOVED', removed_at = :now, removed_by = :by
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'ACTIVE'
                            """)
                    .param("now", Sql.ts(clock.instant()))
                    .param("by", admin.userId())
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .update();
            if (changed == 0) {
                get(admin, id); // not found, for a connection of another tenant too
                throw ApiException.conflict("connection_not_active", "This connection was already removed.");
            }
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                    AuditAction.CONNECTION_REMOVED, TARGET, id));
            return get(admin, id);
        });
    }

    private View get(AdminPrincipal admin, UUID id) {
        return jdbc.sql(SELECT + "WHERE id = :id AND tenant_id = :tenantId")
                .param("id", id).param("tenantId", admin.tenantId())
                .query(ROW).optional().orElseThrow(ApiException::notFound);
    }
}
