package com.smartaxus.vpn.cloud.snapshot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.smartaxus.vpn.cloud.signing.SigningKeys;
import com.smartaxus.vpn.cloud.signing.SnapshotSigner;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestServer;
import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Phase 2 slice 2.2, Cloud's half: the signed device list a Local Server fetches (contract in
 * docs/design/local-server-phase-2.md section 4.2).
 */
class ServerSnapshotTest extends IntegrationTest {

    private static final String SNAPSHOT = "/api/server/v1/snapshot";

    @Test
    void anApprovedServerGetsTheTenantsListSignedInTheExactForm() throws Exception {
        TestAdmin admin = newTenant("Snapshot form");
        TestDevice laptop = approved(admin, "laptop");
        TestDevice office = approved(admin, "office-pc");
        TestDevice waiting = enrolled(admin, "waiting");
        TestDevice gone = approved(admin, "gone");
        connect(admin, laptop, office);
        UUID removed = connect(admin, laptop, gone);
        admin.session().perform(post("/api/v1/connections/" + removed + "/remove")).andExpect(status().isOk());
        admin.session().perform(post("/api/v1/devices/" + gone.deviceId + "/revoke")).andExpect(status().isOk());
        devicePut(office, "/api/device/v1/endpoint", Map.of("endpoint", "198.51.100.20:51820"))
                .andExpect(status().isOk());
        // Another tenant's devices never appear.
        TestAdmin other = newTenant("Snapshot other");
        TestDevice stranger = approved(other, "stranger");
        TestServer server = TestServer.approved(mvc, admin, "office-server", now());

        String answer = get(server, SNAPSHOT).andExpect(status().isOk()).andReturn().getResponse()
                .getContentAsString();
        JsonNode body = json.readTree(answer);
        assertThat(body.get("keySet").asString())
                .isEqualTo(Files.readString(TestSigning.get().keySetFile(), StandardCharsets.US_ASCII).strip());
        String header = new String(Base64.getUrlDecoder().decode(body.get("snapshot").asString().split("\\.")[0]),
                StandardCharsets.UTF_8);
        String snapshotKid = SigningKeys.keyId(SigningKeys.raw(TestSigning.get().snapshot().getPublic()));
        String configKid = SigningKeys.keyId(SigningKeys.raw(TestSigning.get().online().getPublic()));
        assertThat(header).isEqualTo("{\"alg\":\"EdDSA\",\"typ\":\"svpn-snapshot+jws\",\"kid\":\"" + snapshotKid + "\"}");
        assertThat(snapshotKid).isNotEqualTo(configKid);

        JsonNode page = TestSigning.verifiedSnapshot(answer, SnapshotSigner.PAGE_TYPE);
        assertThat(names(page)).containsExactly("snapshotVersion", "page", "pageCount", "tenantId", "serverId",
                "issuedAt", "expiresAt", "devices", "connections");
        assertThat(page.get("snapshotVersion").isIntegralNumber()).isTrue();
        assertThat(page.get("page").asInt()).isEqualTo(1);
        assertThat(page.get("pageCount").asInt()).isEqualTo(1);
        assertThat(page.get("tenantId").asString()).isEqualTo(admin.tenantId().toString());
        assertThat(page.get("serverId").asString()).isEqualTo(server.serverId.toString());
        Instant issued = Instant.parse(page.get("issuedAt").asString());
        assertThat(page.get("issuedAt").asString()).matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ");
        assertThat(issued).isEqualTo(now().truncatedTo(ChronoUnit.SECONDS));
        assertThat(Instant.parse(page.get("expiresAt").asString())).isEqualTo(issued.plus(Duration.ofHours(72)));

        // Every device of the tenant, in every status, in ID order; public keys only.
        List<JsonNode> devices = list(page.get("devices"));
        assertThat(devices).extracting(d -> d.get("name").asString())
                .containsExactlyInAnyOrder("laptop", "office-pc", "waiting", "gone");
        assertThat(devices).extracting(d -> d.get("id").asString()).isSortedAccordingTo(ServerSnapshotTest::uuidOrder);
        for (JsonNode d : devices) {
            assertThat(names(d)).containsExactly("id", "name", "status", "tunnelAddress", "endpoint", "lastSeenAt",
                    "identityKeyId", "wireguardPublicKey");
        }
        JsonNode o = byName(devices, "office-pc");
        assertThat(o.get("status").asString()).isEqualTo("APPROVED");
        assertThat(o.get("tunnelAddress").asString()).matches("100\\.\\d{1,3}\\.1\\.\\d{1,3}");
        assertThat(o.get("endpoint").asString()).isEqualTo("198.51.100.20:51820");
        assertThat(o.get("wireguardPublicKey").asString()).isEqualTo(office.wireguardPublicKey());
        assertThat(o.get("identityKeyId").asString()).isEqualTo(office.keyId());
        // Rounded down to the quarter hour.
        Instant seen = Instant.parse(o.get("lastSeenAt").asString());
        assertThat(seen.getEpochSecond() % 900).isZero();
        assertThat(seen).isBetween(now().minus(Duration.ofMinutes(15)), now());
        JsonNode w = byName(devices, "waiting");
        assertThat(w.get("status").asString()).isEqualTo("PENDING");
        assertThat(w.get("tunnelAddress").isNull()).isTrue();
        assertThat(w.get("endpoint").isNull()).isTrue();
        assertThat(w.get("lastSeenAt").isNull()).isTrue();
        assertThat(byName(devices, "gone").get("status").asString()).isEqualTo("REVOKED");
        // Searched in the signed payload, where the list is.
        assertThat(page.toString()).doesNotContain(stranger.wireguardPublicKey())
                .doesNotContain(stranger.deviceId.toString()).doesNotContain(other.tenantId().toString())
                .doesNotContain(waiting.identityPublicKey()).contains(waiting.deviceId.toString());

        // Only the active connection, with the lower device ID first.
        List<JsonNode> connections = list(page.get("connections"));
        assertThat(connections).hasSize(1);
        JsonNode c = connections.getFirst();
        assertThat(names(c)).containsExactly("id", "deviceA", "deviceB", "createdAt");
        Set<String> pair = Set.of(c.get("deviceA").asString(), c.get("deviceB").asString());
        assertThat(pair).containsExactlyInAnyOrder(laptop.deviceId.toString(), office.deviceId.toString());
        assertThat(uuidOrder(c.get("deviceA").asString(), c.get("deviceB").asString())).isNegative();
        assertThat(c.get("createdAt").asString()).matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ");
    }

    @Test
    void theVersionRisesOnlyWhenTheContentChanges() throws Exception {
        TestAdmin admin = newTenant("Snapshot versions");
        TestDevice a = approved(admin, "a");
        TestDevice b = enrolled(admin, "b");
        TestServer server = TestServer.approved(mvc, admin, "versions", now());
        owner.sql("UPDATE devices SET last_seen_at = :t WHERE id = :id")
                .param("t", java.sql.Timestamp.from(quarter(0).plusSeconds(60))).param("id", a.deviceId).update();

        long v1 = page(server, SNAPSHOT).get("snapshotVersion").asLong();
        // Nothing changed: asked again, the same version; "since" it, a signed statement.
        assertThat(page(server, SNAPSHOT).get("snapshotVersion").asLong()).isEqualTo(v1);
        JsonNode same = stillCurrent(server, v1);
        assertThat(names(same)).containsExactly("snapshotVersion", "pageCount", "tenantId", "serverId", "issuedAt",
                "expiresAt");
        assertThat(same.get("snapshotVersion").asLong()).isEqualTo(v1);
        assertThat(same.get("pageCount").asInt()).isEqualTo(1);
        assertThat(same.get("serverId").asString()).isEqualTo(server.serverId.toString());
        assertThat(Instant.parse(same.get("expiresAt").asString()))
                .isEqualTo(Instant.parse(same.get("issuedAt").asString()).plus(Duration.ofHours(72)));

        // Last contact within the same quarter hour is no change; into the next one, it is.
        setLastSeen(a, quarter(0).plusSeconds(899));
        assertThat(stillCurrent(server, v1).get("snapshotVersion").asLong()).isEqualTo(v1);
        setLastSeen(a, quarter(1));
        long v2 = changedSince(server, v1);

        admin.session().perform(post("/api/v1/devices/" + b.deviceId + "/approve")).andExpect(status().isOk());
        long v3 = changedSince(server, v2);
        TestDevice c = approved(admin, "c");
        long v4 = changedSince(server, v3);
        UUID connection = connect(admin, a, c);
        long v5 = changedSince(server, v4);
        owner.sql("UPDATE devices SET endpoint_address = '203.0.113.7', endpoint_port = 51820, "
                + "endpoint_updated_at = now() WHERE id = :id").param("id", c.deviceId).update();
        long v6 = changedSince(server, v5);
        admin.session().perform(post("/api/v1/connections/" + connection + "/remove")).andExpect(status().isOk());
        long v7 = changedSince(server, v6);
        admin.session().perform(post("/api/v1/devices/" + c.deviceId + "/revoke")).andExpect(status().isOk());
        long v8 = changedSince(server, v7);
        assertThat(List.of(v1, v2, v3, v4, v5, v6, v7, v8)).isSorted().doesNotHaveDuplicates();
        assertThat(stillCurrent(server, v8).get("snapshotVersion").asLong()).isEqualTo(v8);
    }

    @Test
    void keptVersionsAndTheChecksOnAHeldVersion() throws Exception {
        TestAdmin admin = newTenant("Snapshot kept");
        approved(admin, "first");
        TestServer server = TestServer.approved(mvc, admin, "kept", now());
        long v1 = page(server, SNAPSHOT).get("snapshotVersion").asLong();

        approved(admin, "second");
        long v2 = changedSince(server, v1);
        // The older version stays while the next one appears, so a fetch can finish.
        assertThat(page(server, SNAPSHOT + "/" + v1 + "/pages/1").get("snapshotVersion").asLong()).isEqualTo(v1);
        approved(admin, "third");
        long v3 = changedSince(server, v2);
        get(server, SNAPSHOT + "/" + v1 + "/pages/1").andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("snapshot_version_gone"));
        assertThat(page(server, SNAPSHOT + "/" + v2 + "/pages/1").get("devices").size()).isEqualTo(2);
        assertThat(page(server, SNAPSHOT + "/" + v3 + "/pages/1").get("devices").size()).isEqualTo(3);
        get(server, SNAPSHOT + "/" + v3 + "/pages/2").andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("page_not_found"));
        get(server, SNAPSHOT + "/" + (v3 + 100) + "/pages/1").andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("snapshot_version_gone"));
        assertThat(owner.sql("SELECT count(*) FROM server_snapshots WHERE tenant_id = :t")
                .param("t", admin.tenantId()).query(Long.class).single()).isEqualTo(2);

        // A version Cloud never made, far ahead of its clock, is refused.
        long farAhead = now().getEpochSecond() + 120;
        get(server, SNAPSHOT + "/since/" + farAhead).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("snapshot_version_unknown"));
        // One Cloud no longer has (as after a restore), within a minute of its clock, is overtaken.
        long held = now().getEpochSecond() + 59;
        assertThat(held).isGreaterThan(v3);
        JsonNode overtaken = page(server, SNAPSHOT + "/since/" + held);
        long v4 = overtaken.get("snapshotVersion").asLong();
        assertThat(v4).isGreaterThan(held);
        assertThat(overtaken.get("devices").size()).isEqualTo(3);
        // A version Cloud has is never refused, even when it is ahead of Cloud's clock.
        clock.advance(Duration.ofMinutes(-10));
        try {
            assertThat(v4).isGreaterThan(now().getEpochSecond() + 60);
            assertThat(stillCurrent(server, v4).get("snapshotVersion").asLong()).isEqualTo(v4);
        } finally {
            clock.advance(Duration.ofMinutes(10));
        }

        // Only positive whole numbers.
        for (String bad : List.of("/since/0", "/since/-1", "/since/01", "/since/abc", "/since/99999999999999999999",
                "/" + v4 + "/pages/0", "/" + v4 + "/pages/x", "/0/pages/1")) {
            get(server, SNAPSHOT + bad).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("bad_request"));
        }
    }

    @Test
    void onlyAnApprovedServerWithAServerTokenForThisRequestGetsTheList() throws Exception {
        TestAdmin admin = newTenant("Snapshot rights");
        TestDevice device = approved(admin, "device");
        TestServer pending = TestServer.registered(mvc, admin, "pending", now());
        for (String path : List.of(SNAPSHOT, SNAPSHOT + "/since/1", SNAPSHOT + "/1/pages/1")) {
            get(pending, path).andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("server_not_approved"));
        }
        assertThat(owner.sql("SELECT count(*) FROM server_snapshots WHERE tenant_id = :t")
                .param("t", admin.tenantId()).query(Long.class).single()).isZero();

        TestServer server = TestServer.approved(mvc, admin, "approved", now());
        // A token signed for another path, a device's token, and no token.
        server.signedGet(mvc, SNAPSHOT, server.token("GET", "/api/server/v1/status", now()))
                .andExpect(status().isUnauthorized());
        deviceGet(device, SNAPSHOT).andExpect(status().isUnauthorized());
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(SNAPSHOT))
                .andExpect(status().isUnauthorized());

        admin.session().perform(post("/api/v1/servers/" + server.serverId + "/revoke")).andExpect(status().isOk());
        get(server, SNAPSHOT).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("server_revoked"));
    }

    @Test
    void serversAskingTogetherAfterAChangeMakeOneVersion() throws Exception {
        TestAdmin admin = newTenant("Snapshot together");
        approved(admin, "first");
        TestServer one = TestServer.approved(mvc, admin, "one", now());
        TestServer two = TestServer.approved(mvc, admin, "two", now());
        long v1 = page(one, SNAPSHOT).get("snapshotVersion").asLong();
        approved(admin, "second");

        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<Long>> answers = new ArrayList<>();
            for (TestServer s : List.of(one, two, one, two)) {
                answers.add(pool.submit(() -> {
                    start.await();
                    return page(s, SNAPSHOT + "/since/" + v1).get("snapshotVersion").asLong();
                }));
            }
            start.countDown();
            Set<Long> versions = new HashSet<>();
            for (Future<Long> f : answers) {
                versions.add(f.get());
            }
            assertThat(versions).hasSize(1);
            assertThat(versions.iterator().next()).isGreaterThan(v1);
        } finally {
            pool.shutdownNow();
        }
        assertThat(owner.sql("SELECT count(*) FROM server_snapshots WHERE tenant_id = :t AND version > :v")
                .param("t", admin.tenantId()).param("v", v1).query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void aFullPageStaysUnderOneMebibyte() throws Exception {
        assertThat(SnapshotService.pageCount(0, 0)).isEqualTo(1);
        assertThat(SnapshotService.pageCount(1000, 1000)).isEqualTo(1);
        assertThat(SnapshotService.pageCount(1001, 0)).isEqualTo(2);
        assertThat(SnapshotService.pageCount(10, 2001)).isEqualTo(3);
        assertThat(SnapshotService.pageCount(65279, 0)).isEqualTo(66);

        TestAdmin admin = newTenant("Snapshot size");
        fillWorstCase(admin, 1001, 1000);
        TestServer server = TestServer.approved(mvc, admin, "size", now());

        byte[] body = get(server, SNAPSHOT).andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        assertThat(body.length).as("a full page's whole answer, in bytes").isLessThan(1_048_576);
        JsonNode first = TestSigning.verifiedSnapshot(new String(body, StandardCharsets.UTF_8), SnapshotSigner.PAGE_TYPE);
        assertThat(first.get("pageCount").asInt()).isEqualTo(2);
        assertThat(first.get("devices").size()).isEqualTo(1000);
        assertThat(first.get("connections").size()).isEqualTo(1000);
        assertThat(first.get("devices").get(0).get("name").asString()).hasSize(63);
        assertThat(first.get("devices").get(0).get("endpoint").asString()).hasSize(47);
        long version = first.get("snapshotVersion").asLong();
        JsonNode second = page(server, SNAPSHOT + "/" + version + "/pages/2");
        assertThat(second.get("page").asInt()).isEqualTo(2);
        assertThat(second.get("devices").size()).isEqualTo(1);
        assertThat(second.get("connections").size()).isZero();
        System.out.println("Worst-case snapshot answer: " + body.length + " bytes for 1,000 devices and 1,000 connections");
    }

    // ---- Helpers ----------------------------------------------------------------------------------

    private org.springframework.test.web.servlet.ResultActions get(TestServer server, String path) throws Exception {
        return server.signedGet(mvc, path, now());
    }

    /** A page's payload, checked as a Local Server checks it. */
    private JsonNode page(TestServer server, String path) throws Exception {
        String answer = get(server, path).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return TestSigning.verifiedSnapshot(answer, SnapshotSigner.PAGE_TYPE);
    }

    private JsonNode stillCurrent(TestServer server, long version) throws Exception {
        String answer = get(server, SNAPSHOT + "/since/" + version).andExpect(status().isOk()).andReturn()
                .getResponse().getContentAsString();
        return TestSigning.verifiedSnapshot(answer, SnapshotSigner.CURRENT_TYPE);
    }

    /** Asks "since {@code version}" and expects page 1 of a newer version; returns that version. */
    private long changedSince(TestServer server, long version) throws Exception {
        JsonNode page = page(server, SNAPSHOT + "/since/" + version);
        assertThat(page.get("page").asInt()).isEqualTo(1);
        long newer = page.get("snapshotVersion").asLong();
        assertThat(newer).isGreaterThan(version);
        return newer;
    }

    private UUID connect(TestAdmin admin, TestDevice a, TestDevice b) throws Exception {
        JsonNode created = body(admin.session().perform(postJson("/api/v1/connections",
                Map.of("deviceAId", a.deviceId.toString(), "deviceBId", b.deviceId.toString())))
                .andExpect(status().isCreated()));
        return UUID.fromString(created.get("id").asString());
    }

    private void setLastSeen(TestDevice device, Instant at) {
        owner.sql("UPDATE devices SET last_seen_at = :t WHERE id = :id")
                .param("t", java.sql.Timestamp.from(at)).param("id", device.deviceId).update();
    }

    /** The start of the quarter hour {@code n} quarters after the one an hour before now. */
    private Instant quarter(int n) {
        long s = now().minus(Duration.ofHours(1)).getEpochSecond();
        return Instant.ofEpochSecond(s - s % 900 + n * 900L);
    }

    /**
     * {@code devices} approved devices with 63-character names and the longest endpoints, and
     * {@code connections} connections between them, made directly in the database.
     */
    private void fillWorstCase(TestAdmin admin, int devices, int connections) {
        owner.sql("""
                        WITH codes AS (
                            INSERT INTO enrollment_codes (tenant_id, code_hash, label, created_by, created_at, expires_at)
                            SELECT :t, sha256(convert_to('size-' || CAST(:t AS text) || '-' || o, 'UTF8')), CAST(o AS text),
                                   :by, now(), now() + interval '15 min'
                            FROM generate_series(1, :n) AS o
                            RETURNING id, label),
                        -- Each code with its creation line, as the API writes one (AuditTest checks every code).
                        logged AS (
                            INSERT INTO audit_events (occurred_at, tenant_id, actor_type, actor_id, action, target_type,
                                                      target_id, outcome)
                            SELECT now(), :t, 'ADMIN', :by, 'ENROLLMENT_CODE_CREATED', 'ENROLLMENT_CODE', id, 'SUCCESS'
                            FROM codes)
                        INSERT INTO devices (tenant_id, name, status, identity_public_key, identity_key_id,
                                             wireguard_public_key, enrollment_code_id, enrolled_at, decided_at,
                                             decided_by, tunnel_address, endpoint_address, endpoint_port,
                                             endpoint_updated_at, last_seen_at)
                        SELECT :t, rpad('device-' || label || '-', 63, 'x'), 'APPROVED',
                               sha256(convert_to('id-' || CAST(:t AS text) || '-' || label, 'UTF8')),
                               substr(encode(sha256(convert_to('kid-' || CAST(:t AS text) || '-' || label, 'UTF8')), 'hex'), 1, 43),
                               sha256(convert_to('wg-' || CAST(:t AS text) || '-' || label, 'UTF8')),
                               id, now(), now(), :by,
                               set_masklen(CAST((SELECT ipv4_block FROM tenants WHERE id = :t) AS inet) + 256 + CAST(label AS int), 32),
                               CAST('2a01:4f8f:1234:5678:9abc:def0:1234:5678' AS inet), 65535, now(), now()
                        FROM codes""")
                .param("t", admin.tenantId()).param("by", admin.userId()).param("n", devices).update();
        owner.sql("""
                        WITH numbered AS (
                            SELECT id, row_number() OVER (ORDER BY id) AS n FROM devices WHERE tenant_id = :t)
                        INSERT INTO connections (tenant_id, device_a_id, device_b_id, created_by, created_at)
                        SELECT :t, least(x.id, y.id), greatest(x.id, y.id), :by, now()
                        FROM numbered x JOIN numbered y ON y.n = x.n + 1
                        WHERE x.n <= :c""")
                .param("t", admin.tenantId()).param("by", admin.userId()).param("c", connections).update();
    }

    private static List<String> names(JsonNode node) {
        return List.copyOf(node.propertyNames());
    }

    private static List<JsonNode> list(JsonNode array) {
        List<JsonNode> out = new ArrayList<>();
        array.forEach(out::add);
        return out;
    }

    private static JsonNode byName(List<JsonNode> devices, String name) {
        return devices.stream().filter(d -> d.get("name").asString().equals(name)).findFirst().orElseThrow();
    }

    /** PostgreSQL's order of UUIDs: byte by byte, which for the text form is character order. */
    private static int uuidOrder(String a, String b) {
        return a.compareTo(b);
    }
}
