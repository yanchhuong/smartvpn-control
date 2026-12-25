package com.smartaxus.vpn.local.devicelist;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.smartaxus.vpn.local.audit.AuditAction;
import com.smartaxus.vpn.local.audit.AuditLog;
import com.smartaxus.vpn.local.audit.AuditRecord;
import com.smartaxus.vpn.local.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.local.cloud.CloudClient;
import com.smartaxus.vpn.local.cloud.CloudConnection;
import com.smartaxus.vpn.local.cloud.CloudException;
import com.smartaxus.vpn.local.cloud.IdentityKeyStore;
import com.smartaxus.vpn.local.cloud.KeySet;
import com.smartaxus.vpn.local.cloud.TrustRoots;
import com.smartaxus.vpn.local.common.ApiException;
import com.smartaxus.vpn.local.common.Sql;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The company's device list, owned by Cloud and kept here (D-SVPN-025, D-SVPN-026; slice 2.2 contract,
 * plan section 4.2).
 *
 * <ul>
 * <li>Every minute, while this server is APPROVED, it asks Cloud whether its list is still current,
 * and fetches every page of a newer version.</li>
 * <li>It accepts only what it can verify: a key set signed by a built-in root and never older than the
 * one it holds, and pages signed with a {@code server-snapshot} key, for this server and tenant, all
 * of one version higher than the one held. Only a complete version replaces the stored list.</li>
 * <li>Any failure leaves the stored list as it was. Past its time, or while this server is not
 * APPROVED, the list is still shown, but every device's status is UNKNOWN.</li>
 * </ul>
 */
@Service
public class DeviceListService {

    /** The most devices or connections the local API returns in one call. */
    public static final int MAX_LIMIT = 500;

    private static final Logger log = LoggerFactory.getLogger(DeviceListService.class);
    private static final String TARGET = "DEVICE_LIST";

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final IdentityKeyStore keys;
    private final CloudClient cloud;
    private final TrustRoots trust;
    private final TransactionTemplate tx;

    public DeviceListService(JdbcClient jdbc, AuditLog audit, Clock clock, IdentityKeyStore keys,
            CloudConnection connection, TrustRoots trust, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.keys = keys;
        this.cloud = connection.client().orElse(null);
        this.trust = trust;
        this.tx = new TransactionTemplate(transactions);
    }

    /** The current registration, as far as the list cares. */
    private record Registration(UUID serverId, UUID tenantId, String status) {
    }

    private record State(Long version, Integer pageCount, Integer deviceCount, Integer connectionCount,
            Instant receivedAt, Instant currentUntil, Instant notCurrentSince, Instant lastAttemptAt,
            Instant lastContactAt, String lastError) {
    }

    /**
     * The list's state, as the dashboard shows it.
     *
     * @param current whether devices show Cloud's status; false means every status reads UNKNOWN
     * @param notCurrentReason {@code no_list}, {@code server_not_approved} or {@code expired}; null while current
     * @param lastError why the last attempt failed, as a fixed word; null if it worked
     */
    public record View(Long version, Integer pageCount, Integer deviceCount, Integer connectionCount, Instant receivedAt,
            Instant currentUntil, boolean current, String notCurrentReason, Instant lastAttemptAt, Instant lastContactAt,
            String lastError, Long keySetVersion) {
    }

    /** A device as Cloud sent it; {@code status} is UNKNOWN while the list is not current. */
    public record DeviceView(UUID id, String name, String status, String lastKnownStatus, String tunnelAddress,
            String endpoint, Instant lastSeenAt, String identityKeyId, String wireguardPublicKey) {
    }

    public record ConnectionView(UUID id, UUID deviceA, UUID deviceB, Instant createdAt) {
    }

    // ---- Reading ----------------------------------------------------------------------------------

    public View view() {
        State s = state();
        Optional<String> reason = notCurrentReason(s, registration(), clock.instant());
        return new View(s.version(), s.pageCount(), s.deviceCount(), s.connectionCount(), s.receivedAt(),
                s.currentUntil(), reason.isEmpty(), reason.orElse(null), s.lastAttemptAt(), s.lastContactAt(),
                s.lastError(), newestKeySetVersion());
    }

    public List<DeviceView> devices(Integer limit, UUID after) {
        boolean current = notCurrentReason(state(), registration(), clock.instant()).isEmpty();
        return jdbc.sql("""
                        SELECT id, name, status, tunnel_address, endpoint, last_seen_at, identity_key_id,
                               wireguard_public_key
                        FROM device_list_devices
                        WHERE CAST(:after AS uuid) IS NULL OR id > CAST(:after AS uuid)
                        ORDER BY id LIMIT :limit
                        """)
                .param("after", after).param("limit", limit(limit))
                .query((rs, n) -> new DeviceView(Sql.uuid(rs, "id"), rs.getString("name"),
                        current ? rs.getString("status") : "UNKNOWN", rs.getString("status"),
                        rs.getString("tunnel_address"), rs.getString("endpoint"), Sql.instant(rs, "last_seen_at"),
                        rs.getString("identity_key_id"), rs.getString("wireguard_public_key")))
                .list();
    }

    public List<ConnectionView> connections(Integer limit, UUID after) {
        return jdbc.sql("""
                        SELECT id, device_a, device_b, created_at FROM device_list_connections
                        WHERE CAST(:after AS uuid) IS NULL OR id > CAST(:after AS uuid)
                        ORDER BY id LIMIT :limit
                        """)
                .param("after", after).param("limit", limit(limit))
                .query((rs, n) -> new ConnectionView(Sql.uuid(rs, "id"), Sql.uuid(rs, "device_a"),
                        Sql.uuid(rs, "device_b"), Sql.instant(rs, "created_at")))
                .list();
    }

    private static int limit(Integer limit) {
        if (limit == null) {
            return MAX_LIMIT;
        }
        if (limit < 1 || limit > MAX_LIMIT) {
            throw ApiException.badRequest("validation_failed", "limit must be 1 to " + MAX_LIMIT + ".");
        }
        return limit;
    }

    // ---- Fetching ---------------------------------------------------------------------------------

    /** Every minute; also what the dashboard's "check now" calls. */
    @Scheduled(fixedDelayString = "${smartvpn.local.cloud.status-interval}",
            initialDelayString = "${smartvpn.local.cloud.status-interval}")
    public synchronized View refresh() {
        Registration reg = registration();
        if (cloud != null && reg != null && "APPROVED".equals(reg.status())) {
            fetch(reg);
        }
        noteCurrentness();
        return view();
    }

    private void fetch(Registration reg) {
        Instant now = clock.instant();
        State before = state();
        String error = null;
        boolean accepted = false;
        try {
            if (trust.roots().isEmpty()) {
                throw new Snapshots.Refused("no_root_key");
            }
            accepted = fetchVerified(reg, before, now);
        } catch (Snapshots.Refused e) {
            error = e.reason;
            // Something Cloud sent did not verify: worth an administrator's attention, once per reason.
            if (!"no_root_key".equals(e.reason) && !e.reason.equals(before.lastError())) {
                audit.recordIndependently(AuditRecord.failure(ActorType.SYSTEM, null, AuditAction.DEVICE_LIST_REFUSED,
                        TARGET, null, e.reason));
            }
        } catch (CloudException e) {
            error = e.reason();
        }
        boolean contacted = accepted;
        String lastError = error;
        jdbc.sql("""
                        UPDATE device_list SET last_attempt_at = :now, last_error = CAST(:error AS text),
                            last_contact_at = CASE WHEN :contacted THEN CAST(:now AS timestamptz) ELSE last_contact_at END
                        WHERE id = 1
                        """)
                .param("now", Sql.ts(now)).param("error", lastError).param("contacted", contacted).update();
        if (error != null && !error.equals(before.lastError())) {
            log.warn("Could not update the device list from Cloud: {}. The saved list stays as it was.", error);
        }
    }

    /** True if Cloud's answer was accepted: a newer list stored, or the held one confirmed. */
    private boolean fetchVerified(Registration reg, State held, Instant now) throws Snapshots.Refused, CloudException {
        CloudClient.SnapshotAnswer answer = held.version() == null
                ? cloud.snapshot(keys.current())
                : cloud.snapshotSince(keys.current(), held.version());
        KeySet keySet = acceptKeySet(answer.keySet(), now);
        String type = Snapshots.type(answer.snapshot());
        if (Snapshots.CURRENT_TYPE.equals(type)) {
            Snapshots.Current c = Snapshots.current(answer.snapshot(), keySet, now);
            addressedHere(c.serverId(), c.tenantId(), reg);
            if (held.version() == null || c.version() != held.version() || c.pageCount() != held.pageCount()) {
                throw new Snapshots.Refused("snapshot_not_held");
            }
            jdbc.sql("UPDATE device_list SET current_until = greatest(current_until, :until) WHERE id = 1 AND version = :v")
                    .param("until", Sql.ts(c.expiresAt())).param("v", held.version()).update();
            return true;
        }
        if (!Snapshots.PAGE_TYPE.equals(type)) {
            throw new Snapshots.Refused("snapshot_wrong_type");
        }
        Snapshots.Page first = Snapshots.page(answer.snapshot(), keySet, now);
        addressedHere(first.serverId(), first.tenantId(), reg);
        if (first.page() != 1) {
            throw new Snapshots.Refused("snapshot_wrong_page");
        }
        if (held.version() != null && first.version() <= held.version()) {
            throw new Snapshots.Refused("snapshot_older");
        }
        List<Snapshots.Page> pages = new ArrayList<>();
        pages.add(first);
        for (int n = 2; n <= first.pageCount(); n++) {
            CloudClient.SnapshotAnswer more = cloud.snapshotPage(keys.current(), first.version(), n);
            keySet = acceptKeySet(more.keySet(), now);
            if (!Snapshots.PAGE_TYPE.equals(Snapshots.type(more.snapshot()))) {
                throw new Snapshots.Refused("snapshot_wrong_type");
            }
            Snapshots.Page p = Snapshots.page(more.snapshot(), keySet, now);
            addressedHere(p.serverId(), p.tenantId(), reg);
            if (p.version() != first.version() || p.pageCount() != first.pageCount()) {
                throw new Snapshots.Refused("snapshot_mixed_versions");
            }
            if (p.page() != n) {
                throw new Snapshots.Refused("snapshot_wrong_page");
            }
            pages.add(p);
        }
        store(pages, now);
        return true;
    }

    private static void addressedHere(UUID serverId, UUID tenantId, Registration reg) throws Snapshots.Refused {
        if (!serverId.equals(reg.serverId())) {
            throw new Snapshots.Refused("snapshot_other_server");
        }
        if (!tenantId.equals(reg.tenantId())) {
            throw new Snapshots.Refused("snapshot_other_tenant");
        }
    }

    /**
     * Checks Cloud's key set against the built-in roots, stores it if it is newer than the one held,
     * and returns the newest one held. An older key set, or another one under the same version, is
     * refused: an old key set could bring back a withdrawn key.
     */
    private KeySet acceptKeySet(String jws, Instant now) throws Snapshots.Refused {
        KeySet received;
        try {
            received = KeySet.verify(jws, trust.roots());
        } catch (IllegalArgumentException e) {
            throw new Snapshots.Refused("key_set_not_trusted");
        }
        Optional<String> heldJws = jdbc.sql("SELECT jws FROM key_sets ORDER BY version DESC LIMIT 1")
                .query(String.class).optional();
        if (heldJws.isPresent()) {
            KeySet held;
            try {
                held = KeySet.verify(heldJws.get(), trust.roots());
            } catch (IllegalArgumentException e) {
                // Stored by another build that trusted another root: it means nothing to this one.
                held = null;
            }
            if (held != null) {
                if (received.version() < held.version()) {
                    throw new Snapshots.Refused("key_set_older");
                }
                if (received.version() == held.version()) {
                    if (!received.jws().equals(held.jws())) {
                        throw new Snapshots.Refused("key_set_changed");
                    }
                    return held;
                }
            }
        }
        if (jdbc.sql("SELECT count(*) FROM key_sets WHERE version >= :v").param("v", received.version())
                .query(Long.class).single() > 0) {
            throw new Snapshots.Refused("key_set_older");
        }
        jdbc.sql("INSERT INTO key_sets (version, jws, issued_at, received_at) VALUES (:v, :jws, :issued, :now)")
                .param("v", received.version()).param("jws", received.jws())
                .param("issued", Sql.ts(received.issuedAt())).param("now", Sql.ts(now)).update();
        log.info("Accepted Cloud's key set version {}.", received.version());
        return received;
    }

    /** Replaces the stored list with a complete, verified version, in one transaction. */
    private void store(List<Snapshots.Page> pages, Instant now) throws Snapshots.Refused {
        Set<UUID> deviceIds = new HashSet<>();
        Set<UUID> connectionIds = new HashSet<>();
        List<Snapshots.Device> devices = new ArrayList<>();
        List<Snapshots.Connection> connections = new ArrayList<>();
        Instant until = null;
        for (Snapshots.Page p : pages) {
            for (Snapshots.Device d : p.devices()) {
                if (!deviceIds.add(d.id())) {
                    throw new Snapshots.Refused("snapshot_duplicate_id");
                }
                devices.add(d);
            }
            for (Snapshots.Connection c : p.connections()) {
                if (!connectionIds.add(c.id())) {
                    throw new Snapshots.Refused("snapshot_duplicate_id");
                }
                connections.add(c);
            }
            until = until == null || p.expiresAt().isBefore(until) ? p.expiresAt() : until;
        }
        for (Snapshots.Connection c : connections) {
            if (!deviceIds.contains(c.deviceA()) || !deviceIds.contains(c.deviceB())) {
                throw new Snapshots.Refused("snapshot_unknown_device");
            }
        }
        Snapshots.Page first = pages.getFirst();
        Instant currentUntil = until;
        tx.executeWithoutResult(s -> {
            deleteContent();
            for (Snapshots.Device d : devices) {
                jdbc.sql("""
                                INSERT INTO device_list_devices (id, name, status, tunnel_address, endpoint, last_seen_at,
                                    identity_key_id, wireguard_public_key)
                                VALUES (:id, :name, :status, :address, :endpoint, :seen, :keyId, :wg)
                                """)
                        .param("id", d.id()).param("name", d.name()).param("status", d.status())
                        .param("address", d.tunnelAddress()).param("endpoint", d.endpoint())
                        .param("seen", Sql.ts(d.lastSeenAt())).param("keyId", d.identityKeyId())
                        .param("wg", d.wireguardPublicKey()).update();
            }
            for (Snapshots.Connection c : connections) {
                jdbc.sql("""
                                INSERT INTO device_list_connections (id, device_a, device_b, created_at)
                                VALUES (:id, :a, :b, :created)
                                """)
                        .param("id", c.id()).param("a", c.deviceA()).param("b", c.deviceB())
                        .param("created", Sql.ts(c.createdAt())).update();
            }
            jdbc.sql("""
                            UPDATE device_list SET version = :v, page_count = :pages, device_count = :devices,
                                connection_count = :connections, received_at = :now, current_until = :until
                            WHERE id = 1
                            """)
                    .param("v", first.version()).param("pages", first.pageCount()).param("devices", devices.size())
                    .param("connections", connections.size()).param("now", Sql.ts(now))
                    .param("until", Sql.ts(currentUntil)).update();
        });
        log.info("Device list version {} accepted: {} devices, {} connections, current until {}.", first.version(),
                devices.size(), connections.size(), currentUntil);
    }

    /** Forgets the stored list. Called by a registration reset, inside its transaction. */
    public void clear() {
        deleteContent();
        jdbc.sql("""
                        UPDATE device_list SET version = NULL, page_count = NULL, device_count = NULL,
                            connection_count = NULL, received_at = NULL, current_until = NULL, not_current_since = NULL,
                            last_attempt_at = NULL, last_contact_at = NULL, last_error = NULL
                        WHERE id = 1
                        """).update();
    }

    private void deleteContent() {
        jdbc.sql("DELETE FROM device_list_connections").update();
        jdbc.sql("DELETE FROM device_list_devices").update();
    }

    /** Records, and audits once, when a held list stops or starts counting as current. */
    private void noteCurrentness() {
        State s = state();
        if (s.version() == null) {
            return;
        }
        Instant now = clock.instant();
        Optional<String> reason = notCurrentReason(s, registration(), now);
        if (reason.isPresent() && s.notCurrentSince() == null) {
            tx.executeWithoutResult(t -> {
                jdbc.sql("UPDATE device_list SET not_current_since = :now WHERE id = 1").param("now", Sql.ts(now))
                        .update();
                audit.record(AuditRecord.failure(ActorType.SYSTEM, null, AuditAction.DEVICE_LIST_NOT_CURRENT, TARGET,
                        null, reason.get()).with(Map.of("version", String.valueOf(s.version()))));
            });
            log.warn("The device list (version {}) no longer counts as current: {}. Every device's status now reads "
                    + "UNKNOWN.", s.version(), reason.get());
        } else if (reason.isEmpty() && s.notCurrentSince() != null) {
            jdbc.sql("UPDATE device_list SET not_current_since = NULL WHERE id = 1").update();
        }
    }

    private static Optional<String> notCurrentReason(State s, Registration reg, Instant now) {
        if (s.version() == null) {
            return Optional.of("no_list");
        }
        if (reg == null || !"APPROVED".equals(reg.status())) {
            return Optional.of("server_not_approved");
        }
        if (!now.isBefore(s.currentUntil())) {
            return Optional.of("expired");
        }
        return Optional.empty();
    }

    private State state() {
        return jdbc.sql("""
                        SELECT version, page_count, device_count, connection_count, received_at, current_until,
                               not_current_since, last_attempt_at, last_contact_at, last_error
                        FROM device_list WHERE id = 1
                        """)
                .query((rs, n) -> new State((Long) rs.getObject("version"), (Integer) rs.getObject("page_count"),
                        (Integer) rs.getObject("device_count"), (Integer) rs.getObject("connection_count"),
                        Sql.instant(rs, "received_at"), Sql.instant(rs, "current_until"),
                        Sql.instant(rs, "not_current_since"), Sql.instant(rs, "last_attempt_at"),
                        Sql.instant(rs, "last_contact_at"), rs.getString("last_error")))
                .single();
    }

    private Registration registration() {
        return jdbc.sql("SELECT server_id, tenant_id, status FROM registrations WHERE reset_at IS NULL")
                .query((rs, n) -> new Registration(Sql.uuid(rs, "server_id"), Sql.uuid(rs, "tenant_id"),
                        rs.getString("status")))
                .optional().orElse(null);
    }

    private Long newestKeySetVersion() {
        return jdbc.sql("SELECT max(version) FROM key_sets").query(Long.class).single();
    }
}
