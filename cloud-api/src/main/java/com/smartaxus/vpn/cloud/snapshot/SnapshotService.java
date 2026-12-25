package com.smartaxus.vpn.cloud.snapshot;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.device.DeviceKeys;
import com.smartaxus.vpn.cloud.device.Endpoints;
import com.smartaxus.vpn.cloud.server.ServerPrincipal;
import com.smartaxus.vpn.cloud.server.ServerStatus;
import com.smartaxus.vpn.cloud.signing.ConfigSigner;
import com.smartaxus.vpn.cloud.signing.SnapshotSigner;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * The signed device list a Local Server fetches (Phase 2 slice 2.2, D-SVPN-025; contract in
 * docs/design/local-server-phase-2.md section 4.2). Cloud owns the tenant's devices and connections
 * and sends them whole, cut into pages, each page signed with the {@code server-snapshot} key.
 *
 * <p>A version rises only when the content changes. Cloud works it out when a server asks: it builds
 * the content and stores a new version if it differs from the newest one. That step is one
 * transaction under a per-tenant lock, so servers asking together make one version between them.
 */
@Service
public class SnapshotService {

    /** At most this many devices, and this many connections, on one page. */
    public static final int PAGE_SIZE = 1000;
    /** Versions kept per tenant, so a server fetching one version's pages can finish after a change. */
    static final int KEEP = 2;
    /** Last contact is rounded down to this, so a device's minute-by-minute contact is not a change. */
    static final long LAST_SEEN_STEP_SECONDS = Duration.ofMinutes(15).toSeconds();
    /** A held version this far ahead of Cloud's clock cannot be one Cloud made. */
    static final long AHEAD_ALLOWED_SECONDS = Duration.ofMinutes(1).toSeconds();
    /** Seed of the per-tenant lock; address allocation uses 18, so the two never wait for each other. */
    private static final int LOCK_SEED = 22;

    /** A device as a Local Server sees it: public keys only. */
    public record DeviceEntry(UUID id, String name, String status, String tunnelAddress, String endpoint,
            String lastSeenAt, String identityKeyId, String wireguardPublicKey) {
    }

    /** An active connection between two devices of the tenant; {@code deviceA} is the lower ID. */
    public record ConnectionEntry(UUID id, UUID deviceA, UUID deviceB, String createdAt) {
    }

    /** One page's lists; also the whole content, whose SHA-256 tells whether anything changed. */
    record Lists(List<DeviceEntry> devices, List<ConnectionEntry> connections) {
    }

    /** The signed payload of a page, type {@link SnapshotSigner#PAGE_TYPE}. */
    public record Page(long snapshotVersion, int page, int pageCount, UUID tenantId, UUID serverId,
            String issuedAt, String expiresAt, List<DeviceEntry> devices, List<ConnectionEntry> connections) {
    }

    /** The signed payload saying a version is still the newest, type {@link SnapshotSigner#CURRENT_TYPE}. */
    public record StillCurrent(long snapshotVersion, int pageCount, UUID tenantId, UUID serverId,
            String issuedAt, String expiresAt) {
    }

    /** Every answer: the key set (checked against the Local Server's built-in root) and one signed JWS. */
    public record Answer(String keySet, String snapshot) {
    }

    private record Version(long version, int pageCount, byte[] sha256) {
    }

    private final JdbcClient jdbc;
    private final JsonMapper json;
    private final SnapshotSigner signer;
    private final Clock clock;
    private final TransactionTemplate tx;

    public SnapshotService(JdbcClient jdbc, JsonMapper json, SnapshotSigner signer, Clock clock,
            PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.json = json;
        this.signer = signer;
        this.clock = clock;
        this.tx = new TransactionTemplate(transactions);
    }

    /** Page 1 of the tenant's current version. */
    public Answer current(ServerPrincipal server) {
        ready(server);
        Version current = tx.execute(status -> {
            lock(server.tenantId());
            return ensureCurrent(server.tenantId(), newest(server.tenantId()));
        });
        return page(server, current.version(), current.pageCount(), 1);
    }

    /**
     * For a server holding {@code held}: a "still current" statement if that is the current version,
     * otherwise page 1 of the current version. A version not higher than Cloud's newest is never
     * refused, whatever the clock says. A higher one (after a restore of Cloud's database) is overtaken
     * by a new version, unless it is too far ahead of the clock to be one Cloud made.
     */
    public Answer since(ServerPrincipal server, long held) {
        ready(server);
        UUID tenantId = server.tenantId();
        Version current = tx.execute(status -> {
            lock(tenantId);
            Version newest = newest(tenantId);
            if (newest == null || held > newest.version()) {
                if (held > clock.instant().getEpochSecond() + AHEAD_ALLOWED_SECONDS) {
                    throw new ApiException(HttpStatus.CONFLICT, "snapshot_version_unknown",
                            "Smart Axus Cloud never made this version of the device list. Fetch the list again.");
                }
                Lists content = build(tenantId);
                return store(tenantId, content, sha256(json.writeValueAsBytes(content)), held, newest);
            }
            return ensureCurrent(tenantId, newest);
        });
        if (current.version() == held) {
            return stillCurrent(server, current);
        }
        return page(server, current.version(), current.pageCount(), 1);
    }

    /** One page of a version Cloud still keeps. */
    public Answer page(ServerPrincipal server, long version, int page) {
        ready(server);
        Version stored = jdbc.sql("""
                        SELECT version, page_count, content_sha256 FROM server_snapshots
                        WHERE tenant_id = :t AND version = :v
                        """)
                .param("t", server.tenantId()).param("v", version)
                .query((rs, n) -> new Version(rs.getLong("version"), rs.getInt("page_count"),
                        rs.getBytes("content_sha256")))
                .optional().orElseThrow(() -> new ApiException(HttpStatus.CONFLICT, "snapshot_version_gone",
                        "This version of the device list is no longer kept. Fetch the list again."));
        if (page > stored.pageCount()) {
            throw new ApiException(HttpStatus.NOT_FOUND, "page_not_found", "This version has no such page.");
        }
        return page(server, stored.version(), stored.pageCount(), page);
    }

    /** How many pages {@code devices} devices and {@code connections} connections take: at least 1. */
    public static int pageCount(int devices, int connections) {
        int most = Math.max(devices, connections);
        return Math.max(1, (most + PAGE_SIZE - 1) / PAGE_SIZE);
    }

    // ---- Versions ---------------------------------------------------------------------------------

    /** Only an approved server gets the list, and only when Cloud can sign it. */
    private void ready(ServerPrincipal server) {
        if (server.status() != ServerStatus.APPROVED) {
            throw new ApiException(HttpStatus.FORBIDDEN, "server_not_approved",
                    "This Local Server is not approved yet. A Cloud administrator approves it in the console.");
        }
        if (!signer.enabled()) {
            throw SnapshotSigner.unavailable();
        }
    }

    private void lock(UUID tenantId) {
        jdbc.sql("SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtextextended(CAST(:t AS text), :seed))) AS locked")
                .param("t", tenantId).param("seed", LOCK_SEED).query(Integer.class).single();
    }

    private Version newest(UUID tenantId) {
        return jdbc.sql("""
                        SELECT version, page_count, content_sha256 FROM server_snapshots
                        WHERE tenant_id = :t ORDER BY version DESC LIMIT 1
                        """)
                .param("t", tenantId)
                .query((rs, n) -> new Version(rs.getLong("version"), rs.getInt("page_count"),
                        rs.getBytes("content_sha256")))
                .optional().orElse(null);
    }

    /** The newest version if the content is unchanged, otherwise a new one. Under the tenant's lock. */
    private Version ensureCurrent(UUID tenantId, Version newest) {
        Lists content = build(tenantId);
        byte[] sha256 = sha256(json.writeValueAsBytes(content));
        if (newest != null && Arrays.equals(newest.sha256(), sha256)) {
            return newest;
        }
        return store(tenantId, content, sha256, null, newest);
    }

    /**
     * Stores {@code content} as a new version: Cloud's clock in seconds, or one more than the newest
     * (or than {@code above}) if that is not higher. Keeps the {@link #KEEP} newest versions.
     */
    private Version store(UUID tenantId, Lists content, byte[] sha256, Long above, Version newest) {
        Instant now = clock.instant();
        long version = now.getEpochSecond();
        if (newest != null) {
            version = Math.max(version, newest.version() + 1);
        }
        if (above != null) {
            version = Math.max(version, above + 1);
        }
        int pages = pageCount(content.devices().size(), content.connections().size());
        jdbc.sql("""
                        INSERT INTO server_snapshots (tenant_id, version, content_sha256, page_count, device_count,
                                                      connection_count, created_at)
                        VALUES (:t, :v, :sha, :pages, :devices, :connections, :now)
                        """)
                .param("t", tenantId).param("v", version).param("sha", sha256).param("pages", pages)
                .param("devices", content.devices().size()).param("connections", content.connections().size())
                .param("now", Sql.ts(now)).update();
        for (int p = 1; p <= pages; p++) {
            jdbc.sql("INSERT INTO server_snapshot_pages (tenant_id, version, page, content) VALUES (:t, :v, :p, :c)")
                    .param("t", tenantId).param("v", version).param("p", p)
                    .param("c", json.writeValueAsBytes(slice(content, p))).update();
        }
        jdbc.sql("""
                        DELETE FROM server_snapshots WHERE tenant_id = :t AND version < (
                            SELECT min(version) FROM (SELECT version FROM server_snapshots WHERE tenant_id = :t
                                                      ORDER BY version DESC LIMIT :keep) AS kept)
                        """)
                .param("t", tenantId).param("keep", KEEP).update();
        return new Version(version, pages, sha256);
    }

    // ---- Content ----------------------------------------------------------------------------------

    /** The tenant's devices in every status and its active connections, each in ID order. */
    private Lists build(UUID tenantId) {
        List<DeviceEntry> devices = jdbc.sql("""
                        SELECT id, name, status, identity_key_id, wireguard_public_key, last_seen_at,
                               host(tunnel_address) AS tunnel_address, host(endpoint_address) AS endpoint_host,
                               endpoint_port, family(endpoint_address) AS endpoint_family
                        FROM devices WHERE tenant_id = :t ORDER BY id
                        """)
                .param("t", tenantId)
                .query((rs, n) -> new DeviceEntry(Sql.uuid(rs, "id"), rs.getString("name"), rs.getString("status"),
                        rs.getString("tunnel_address"),
                        rs.getString("endpoint_host") == null ? null : Endpoints.format(rs.getString("endpoint_host"),
                                rs.getInt("endpoint_port"), rs.getInt("endpoint_family") == 6),
                        roundedLastSeen(Sql.instant(rs, "last_seen_at")), rs.getString("identity_key_id"),
                        DeviceKeys.encode(rs.getBytes("wireguard_public_key"))))
                .list();
        List<ConnectionEntry> connections = jdbc.sql("""
                        SELECT id, device_a_id, device_b_id, created_at FROM connections
                        WHERE tenant_id = :t AND status = 'ACTIVE' ORDER BY id
                        """)
                .param("t", tenantId)
                .query((rs, n) -> new ConnectionEntry(Sql.uuid(rs, "id"), Sql.uuid(rs, "device_a_id"),
                        Sql.uuid(rs, "device_b_id"),
                        Sql.instant(rs, "created_at").truncatedTo(ChronoUnit.SECONDS).toString()))
                .list();
        return new Lists(devices, connections);
    }

    static String roundedLastSeen(Instant lastSeen) {
        if (lastSeen == null) {
            return null;
        }
        long s = lastSeen.getEpochSecond();
        return Instant.ofEpochSecond(s - Math.floorMod(s, LAST_SEEN_STEP_SECONDS)).toString();
    }

    private static Lists slice(Lists content, int page) {
        return new Lists(window(content.devices(), page), window(content.connections(), page));
    }

    private static <T> List<T> window(List<T> list, int page) {
        int from = Math.min(list.size(), (page - 1) * PAGE_SIZE);
        int to = Math.min(list.size(), page * PAGE_SIZE);
        return List.copyOf(list.subList(from, to));
    }

    // ---- Signing ----------------------------------------------------------------------------------

    private Answer page(ServerPrincipal server, long version, int pageCount, int page) {
        byte[] stored = jdbc.sql("SELECT content FROM server_snapshot_pages WHERE tenant_id = :t AND version = :v "
                        + "AND page = :p")
                .param("t", server.tenantId()).param("v", version).param("p", page)
                .query(byte[].class).optional()
                .orElseThrow(() -> new ApiException(HttpStatus.CONFLICT, "snapshot_version_gone",
                        "This version of the device list is no longer kept. Fetch the list again."));
        Lists lists = json.readValue(stored, Lists.class);
        ConfigSigner.Validity v = signer.validity();
        Page payload = new Page(version, page, pageCount, server.tenantId(), server.serverId(),
                v.issuedAt().toString(), v.expiresAt().toString(), lists.devices(), lists.connections());
        return new Answer(signer.keySet().jws(),
                signer.sign(SnapshotSigner.PAGE_TYPE, json.writeValueAsBytes(payload)));
    }

    private Answer stillCurrent(ServerPrincipal server, Version current) {
        ConfigSigner.Validity v = signer.validity();
        StillCurrent payload = new StillCurrent(current.version(), current.pageCount(), server.tenantId(),
                server.serverId(), v.issuedAt().toString(), v.expiresAt().toString());
        return new Answer(signer.keySet().jws(),
                signer.sign(SnapshotSigner.CURRENT_TYPE, json.writeValueAsBytes(payload)));
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
