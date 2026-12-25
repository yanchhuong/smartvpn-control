package com.smartaxus.vpn.cloud.device;

import java.time.Clock;
import java.time.Duration;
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
 * What a tenant's administrators do with devices: look at them, approve or reject a pending one,
 * revoke an approved one. Every query is limited to the administrator's tenant; a device of another
 * tenant is "not found".
 */
@Service
public class DeviceService {

    private static final String TARGET = "DEVICE";

    /** A revoked device's tunnel address is not given to another device for this long (D-SVPN-018). */
    public static final Duration ADDRESS_HOLD = Duration.ofDays(30);

    private static final String SELECT = """
            SELECT id, name, status, identity_key_id, wireguard_public_key, enrolled_at, decided_at, decided_by,
                   revoked_at, revoked_by, last_seen_at, host(tunnel_address) AS tunnel_address,
                   host(endpoint_address) AS endpoint_host, endpoint_port, family(endpoint_address) AS endpoint_family
            FROM devices
            """;

    private static final RowMapper<View> ROW = (rs, n) -> new View(Sql.uuid(rs, "id"), rs.getString("name"),
            DeviceStatus.valueOf(rs.getString("status")), rs.getString("identity_key_id"),
            DeviceKeys.encode(rs.getBytes("wireguard_public_key")), Sql.instant(rs, "enrolled_at"),
            Sql.instant(rs, "decided_at"), Sql.uuid(rs, "decided_by"), Sql.instant(rs, "revoked_at"),
            Sql.uuid(rs, "revoked_by"), Sql.instant(rs, "last_seen_at"), rs.getString("tunnel_address"),
            rs.getString("endpoint_host") == null ? null : Endpoints.format(rs.getString("endpoint_host"),
                    rs.getInt("endpoint_port"), rs.getInt("endpoint_family") == 6));

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final TransactionTemplate tx;

    public DeviceService(JdbcClient jdbc, AuditLog audit, Clock clock, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.tx = new TransactionTemplate(transactions);
    }

    /**
     * A device as its tenant's administrators see it. Public keys only.
     *
     * @param tunnelAddress the device's address inside the tunnel, given at approval; kept after revocation
     * @param endpoint where other devices can reach it, as the device reported it; null if it only dials out
     */
    public record View(UUID id, String name, DeviceStatus status, String identityKeyId, String wireguardPublicKey,
            Instant enrolledAt, Instant decidedAt, UUID decidedBy, Instant revokedAt, UUID revokedBy,
            Instant lastSeenAt, String tunnelAddress, String endpoint) {
    }

    public List<View> list(AdminPrincipal admin, DeviceStatus status) {
        return jdbc.sql(SELECT + """
                        WHERE tenant_id = :tenantId AND (CAST(:status AS text) IS NULL OR status = :status)
                        ORDER BY enrolled_at DESC, id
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

    public View approve(AdminPrincipal admin, UUID id) {
        return decide(admin, id, DeviceStatus.APPROVED, AuditAction.DEVICE_APPROVED);
    }

    public View reject(AdminPrincipal admin, UUID id) {
        return decide(admin, id, DeviceStatus.REJECTED, AuditAction.DEVICE_REJECTED);
    }

    private View decide(AdminPrincipal admin, UUID id, DeviceStatus decision, AuditAction action) {
        return tx.execute(status -> {
            Instant now = clock.instant();
            // An approved device gets its tunnel address in the same change; the database refuses an
            // approved device without one.
            String address = decision == DeviceStatus.APPROVED ? allocateIfPending(admin.tenantId(), id, now) : null;
            int changed = jdbc.sql("""
                            UPDATE devices SET status = :decision, decided_at = :now, decided_by = :by,
                                               tunnel_address = CAST(:address AS inet)
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'PENDING'
                            """)
                    .param("decision", decision.name())
                    .param("now", Sql.ts(now))
                    .param("by", admin.userId())
                    .param("address", address)
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .update();
            if (changed == 0) {
                View current = get(admin, id); // not found, for a device of another tenant too
                audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                        action, TARGET, id, "device_not_pending"));
                throw ApiException.conflict("device_not_pending",
                        "Only a pending device can be approved or rejected. This one is "
                                + current.status().name().toLowerCase() + ".");
            }
            AuditRecord done = AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(), action, TARGET, id);
            audit.record(address == null ? done : done.with(Map.of("tunnelAddress", address)));
            return get(admin, id);
        });
    }

    /**
     * The tunnel address for a device about to be approved, or null if it is not pending in this
     * tenant (the approval then fails as before). One allocation per tenant at a time.
     *
     * <p>Addresses run from offset 256 to 65534 of the tenant's /16: the first /24 is kept for Smart
     * VPN's own services and the last address is the broadcast address. An address never given before
     * comes first; a revoked device's address is given again only after {@link #ADDRESS_HOLD}, and only
     * when no never-used address is left.
     */
    private String allocateIfPending(UUID tenantId, UUID deviceId, Instant now) {
        jdbc.sql("SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtextextended(CAST(:t AS text), 18))) AS locked")
                .param("t", tenantId).query(Integer.class).single();
        boolean pending = jdbc.sql("""
                        SELECT count(*) FROM devices WHERE id = :id AND tenant_id = :t AND status = 'PENDING'
                        """)
                .param("id", deviceId).param("t", tenantId).query(Long.class).single() > 0;
        if (!pending) {
            return null;
        }
        return jdbc.sql("""
                        WITH block AS (SELECT ipv4_block::inet AS net FROM tenants WHERE id = :t),
                             used AS (SELECT tunnel_address AS addr,
                                             bool_or(status = 'APPROVED' OR revoked_at > :holdStart) AS held
                                      FROM devices
                                      WHERE tenant_id = :t AND tunnel_address IS NOT NULL
                                      GROUP BY tunnel_address),
                             candidates AS (SELECT set_masklen(block.net + o, 32) AS addr, o
                                            FROM block, generate_series(256, 65534) AS o)
                        SELECT host(c.addr) FROM candidates c LEFT JOIN used u ON u.addr = c.addr
                        WHERE u.held IS NOT TRUE
                        ORDER BY u.addr IS NOT NULL, c.o
                        LIMIT 1
                        """)
                .param("t", tenantId).param("holdStart", Sql.ts(now.minus(ADDRESS_HOLD)))
                .query(String.class).optional()
                .orElseThrow(() -> ApiException.conflict("tunnel_addresses_exhausted",
                        "This organization has no free tunnel address left. Revoked devices' addresses come free "
                                + ADDRESS_HOLD.toDays() + " days after revocation."));
    }

    /**
     * Revokes an approved device. From this moment its signed requests are refused, and it is in no
     * peer list: its connections are removed here, and peer lists only ever include approved devices.
     */
    public View revoke(AdminPrincipal admin, UUID id) {
        return tx.execute(status -> {
            Instant now = clock.instant();
            int changed = jdbc.sql("""
                            UPDATE devices SET status = 'REVOKED', revoked_at = :now, revoked_by = :by
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'APPROVED'
                            """)
                    .param("now", Sql.ts(now))
                    .param("by", admin.userId())
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .update();
            if (changed == 0) {
                View current = get(admin, id);
                audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                        AuditAction.DEVICE_REVOKED, TARGET, id, "device_not_approved"));
                throw ApiException.conflict("device_not_approved", "Only an approved device can be revoked. This one "
                        + "is " + current.status().name().toLowerCase() + ".");
            }
            int connections = jdbc.sql("""
                            UPDATE connections SET status = 'REMOVED', removed_at = :now, removed_by = :by
                            WHERE tenant_id = :tenantId AND status = 'ACTIVE'
                              AND (device_a_id = :id OR device_b_id = :id)
                            """)
                    .param("now", Sql.ts(now))
                    .param("by", admin.userId())
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .update();
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                    AuditAction.DEVICE_REVOKED, TARGET, id)
                    .with(Map.of("connectionsRemoved", Integer.toString(connections))));
            return get(admin, id);
        });
    }
}
