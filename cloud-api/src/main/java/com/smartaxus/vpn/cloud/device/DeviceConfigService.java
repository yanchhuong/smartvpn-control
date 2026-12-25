package com.smartaxus.vpn.cloud.device;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.device.Endpoints.Endpoint;
import com.smartaxus.vpn.cloud.signing.ConfigSigner;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * The configuration the Cloud gives a device, signed (D-SVPN-018, D-SVPN-019). Only an approved
 * device gets one. Its peers are the other ends of its active connections that are themselves
 * approved: with no connection there are no peers, and a revoked, rejected or pending device is never
 * anyone's peer.
 *
 * <p>The device checks the key set against the root built into it, then this configuration against
 * the key set, before it uses anything in it. In Phase 1 each peer is allowed exactly its own tunnel
 * address (/32); routes to networks behind a device come with the Connector (Phase 3).
 */
@Service
public class DeviceConfigService {

    private static final String TARGET = "DEVICE";

    private final JdbcClient jdbc;
    private final ConfigSigner signer;
    private final JsonMapper json;
    private final AuditLog audit;
    private final Clock clock;
    private final TransactionTemplate tx;

    public DeviceConfigService(JdbcClient jdbc, ConfigSigner signer, JsonMapper json, AuditLog audit, Clock clock,
            PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.signer = signer;
        this.json = json;
        this.audit = audit;
        this.clock = clock;
        this.tx = new TransactionTemplate(transactions);
    }

    /** What any enrolled device may ask: how its enrollment stands. */
    public record Status(UUID deviceId, UUID tenantId, DeviceStatus status) {
    }

    /** The answer to GET /config: the key set as installed, and the configuration signed with a key in it. */
    public record SignedConfig(String keySet, String config) {
    }

    /**
     * What is signed. The field order is fixed, and the device reads exactly these bytes.
     *
     * @param version a new, higher number for every configuration issued, so a device refuses an older one
     * @param address this device's tunnel address, /32
     */
    public record Payload(UUID configId, long version, UUID deviceId, UUID tenantId, String name, List<String> roles,
            Instant issuedAt, Instant expiresAt, String address, List<Peer> peers) {
    }

    /**
     * A peer: public information only.
     *
     * @param allowedIps what this device sends to the peer: in Phase 1 only the peer's own /32
     * @param endpoint where to reach the peer, or null if it only dials out
     */
    public record Peer(UUID deviceId, String name, String wireguardPublicKey, List<String> allowedIps,
            String endpoint) {
    }

    /** What a device reports with PUT /endpoint, and the answer. */
    public record EndpointBody(String endpoint) {
    }

    public Status status(DevicePrincipal device) {
        return new Status(device.deviceId(), device.tenantId(), device.status());
    }

    public SignedConfig config(DevicePrincipal device) {
        if (device.status() != DeviceStatus.APPROVED) {
            throw notApproved();
        }
        ConfigSigner.Validity validity = signer.validity();
        Payload payload = tx.execute(status -> {
            // Read again with the status in the query: the answer is built only for a device that is
            // approved at this moment, in its own tenant.
            List<Map<String, Object>> found = jdbc.sql("""
                            SELECT name, host(tunnel_address) AS address FROM devices
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'APPROVED'
                            """)
                    .param("id", device.deviceId()).param("tenantId", device.tenantId())
                    .query().listOfRows();
            if (found.isEmpty()) {
                throw notApproved();
            }
            Map<String, Object> me = found.getFirst();
            List<Peer> peers = jdbc.sql("""
                            SELECT d.id, d.name, d.wireguard_public_key, host(d.tunnel_address) AS address,
                                   host(d.endpoint_address) AS endpoint_host, d.endpoint_port,
                                   family(d.endpoint_address) AS endpoint_family
                            FROM connections c
                            JOIN devices d ON d.tenant_id = c.tenant_id
                                          AND d.id = CASE WHEN c.device_a_id = :me THEN c.device_b_id ELSE c.device_a_id END
                            WHERE c.tenant_id = :tenantId AND c.status = 'ACTIVE'
                              AND (c.device_a_id = :me OR c.device_b_id = :me)
                              AND d.status = 'APPROVED'
                            ORDER BY d.id
                            """)
                    .param("me", device.deviceId()).param("tenantId", device.tenantId())
                    .query((rs, n) -> new Peer(Sql.uuid(rs, "id"), rs.getString("name"),
                            DeviceKeys.encode(rs.getBytes("wireguard_public_key")),
                            List.of(rs.getString("address") + "/32"),
                            rs.getString("endpoint_host") == null ? null : Endpoints.format(
                                    rs.getString("endpoint_host"), rs.getInt("endpoint_port"),
                                    rs.getInt("endpoint_family") == 6)))
                    .list();
            long version = jdbc.sql("SELECT nextval('device_config_version')").query(Long.class).single();
            return new Payload(UUID.randomUUID(), version, device.deviceId(), device.tenantId(),
                    (String) me.get("name"), List.of("client"), validity.issuedAt(), validity.expiresAt(),
                    me.get("address") + "/32", peers);
        });
        return new SignedConfig(signer.keySet().jws(), signer.sign(json.writeValueAsBytes(payload)));
    }

    /**
     * Records where other devices can reach this one, or that it only dials out ({@code null}). An
     * endpoint inside the tenant's tunnel block is refused: the tunnel would send its own packets into
     * itself. Recorded and audited only when it changes.
     */
    public EndpointBody setEndpoint(DevicePrincipal device, String text) {
        if (device.status() != DeviceStatus.APPROVED) {
            throw notApproved();
        }
        String host = null;
        Integer port = null;
        String shown = null;
        if (text != null) {
            Endpoint endpoint;
            try {
                endpoint = Endpoints.parse(text);
            } catch (IllegalArgumentException e) {
                throw ApiException.badRequest("invalid_endpoint", e.getMessage());
            }
            Map<String, Object> checked = jdbc.sql("""
                            SELECT CAST(:a AS inet) <<= ipv4_block AS inside, host(CAST(:a AS inet)) AS canonical
                            FROM tenants WHERE id = :t
                            """)
                    .param("a", endpoint.host()).param("t", device.tenantId()).query().singleRow();
            host = (String) checked.get("canonical");
            port = endpoint.port();
            shown = Endpoints.format(host, port, endpoint.address() instanceof java.net.Inet6Address);
            if (Boolean.TRUE.equals(checked.get("inside"))) {
                throw ApiException.badRequest("invalid_endpoint", "The endpoint " + shown
                        + " is inside this organization's tunnel addresses. Give the address the device has on its "
                        + "own network or on the Internet.");
            }
        }
        String chosenHost = host;
        Integer chosenPort = port;
        String chosen = shown;
        Instant now = clock.instant();
        return tx.execute(status -> {
            int changed = jdbc.sql("""
                            UPDATE devices SET endpoint_address = CAST(:host AS inet), endpoint_port = :port,
                                               endpoint_updated_at = :now
                            WHERE id = :id AND tenant_id = :tenantId AND status = 'APPROVED'
                              AND (endpoint_address IS DISTINCT FROM CAST(:host AS inet)
                                   OR endpoint_port IS DISTINCT FROM :port)
                            """)
                    .param("host", chosenHost)
                    .param("port", chosenPort)
                    .param("now", Sql.ts(now))
                    .param("id", device.deviceId()).param("tenantId", device.tenantId())
                    .update();
            if (changed > 0) {
                AuditRecord r = AuditRecord.success(device.tenantId(), ActorType.DEVICE, device.deviceId(),
                        chosen == null ? AuditAction.DEVICE_ENDPOINT_CLEARED : AuditAction.DEVICE_ENDPOINT_SET,
                        TARGET, device.deviceId());
                audit.record(chosen == null ? r : r.with(Map.of("endpoint", chosen)));
            } else {
                boolean approved = jdbc.sql("""
                                SELECT count(*) FROM devices WHERE id = :id AND tenant_id = :t AND status = 'APPROVED'
                                """)
                        .param("id", device.deviceId()).param("t", device.tenantId()).query(Long.class).single() > 0;
                if (!approved) {
                    throw notApproved();
                }
            }
            return new EndpointBody(chosen);
        });
    }

    private static ApiException notApproved() {
        return ApiException.forbidden("device_not_approved", "This device is waiting for an administrator's approval.");
    }
}
