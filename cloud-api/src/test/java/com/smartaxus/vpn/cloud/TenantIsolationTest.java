package com.smartaxus.vpn.cloud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import com.smartaxus.vpn.cloud.signing.SnapshotSigner;
import com.smartaxus.vpn.cloud.support.ConsoleSession;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestServer;
import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.databind.JsonNode;

/**
 * S3-06: an administrator of Tenant A can do nothing with, and learn nothing about, Tenant B.
 *
 * <p>Every endpoint of the application is in one of the tables below. An endpoint that takes an ID
 * has a probe: called by A with B's ID it must answer exactly as it does for an ID that does not
 * exist, and B's data must be unchanged. An endpoint that lists must not show B's rows. A new
 * endpoint that is in no table fails {@link #everyEndpointHasACrossTenantCheck}.
 */
class TenantIsolationTest extends IntegrationTest {

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlers;

    private TestAdmin a;
    private TestAdmin b;
    private TestDevice bPending;
    private TestDevice bApproved;
    private TestDevice bApproved2;
    private TestDevice aApproved;
    private String bCodeId;
    private String bConnectionId;
    /** A second console user of B, who is not an owner: a change to them would go through if A could reach them. */
    private TestAdmin bViewer;
    /** B's Local Servers (D-SVPN-024): one waiting for approval, one approved. */
    private TestServer bServerPending;
    private TestServer bServerApproved;

    /** An endpoint that takes something of a tenant by ID. */
    private record Probe(String route, String method, String path, Object body) {
    }

    @BeforeEach
    void twoTenants() throws Exception {
        a = newTenant("Isolation A");
        b = newTenant("Isolation B");
        aApproved = approved(a, "a-approved");
        bPending = enrolled(b, "b-pending");
        bApproved = approved(b, "b-approved");
        bApproved2 = approved(b, "b-approved-2");
        bCodeId = body(b.session().perform(postJson("/api/v1/enrollment-codes", Map.of("label", "b-secret-label")))
                .andExpect(status().isCreated())).get("id").asString();
        bConnectionId = body(b.session().perform(postJson("/api/v1/connections", Map.of("deviceAId",
                bApproved.deviceId.toString(), "deviceBId", bApproved2.deviceId.toString())))
                .andExpect(status().isCreated())).get("id").asString();
        bViewer = newUser(b, "VIEWER");
        bServerPending = TestServer.registered(mvc, b, "b-server-pending", now());
        bServerApproved = TestServer.approved(mvc, b, "b-server-approved", now());
    }

    /** Endpoints that take an ID: route, and the call A makes with B's ID. */
    private List<Probe> probes() {
        List<Probe> probes = new ArrayList<>();
        probes.add(new Probe("GET /api/v1/devices/{id}", "GET", "/api/v1/devices/" + bApproved.deviceId, null));
        probes.add(new Probe("POST /api/v1/devices/{id}/approve", "POST",
                "/api/v1/devices/" + bPending.deviceId + "/approve", null));
        probes.add(new Probe("POST /api/v1/devices/{id}/reject", "POST",
                "/api/v1/devices/" + bPending.deviceId + "/reject", null));
        probes.add(new Probe("POST /api/v1/devices/{id}/revoke", "POST",
                "/api/v1/devices/" + bApproved.deviceId + "/revoke", null));
        probes.add(new Probe("POST /api/v1/enrollment-codes/{id}/revoke", "POST",
                "/api/v1/enrollment-codes/" + bCodeId + "/revoke", null));
        probes.add(new Probe("POST /api/v1/connections/{id}/remove", "POST",
                "/api/v1/connections/" + bConnectionId + "/remove", null));
        // A connection between a device of A and a device of B, and between two devices of B.
        probes.add(new Probe("POST /api/v1/connections", "POST", "/api/v1/connections", Map.of("deviceAId",
                aApproved.deviceId.toString(), "deviceBId", bApproved.deviceId.toString())));
        probes.add(new Probe("POST /api/v1/connections", "POST", "/api/v1/connections", Map.of("deviceAId",
                bApproved.deviceId.toString(), "deviceBId", bApproved2.deviceId.toString())));
        // B's console users: make B's viewer an owner, disable, enable, and reset B's owner.
        probes.add(new Probe("POST /api/v1/console-users/{id}/role", "POST",
                "/api/v1/console-users/" + bViewer.userId() + "/role", Map.of("role", "OWNER")));
        probes.add(new Probe("POST /api/v1/console-users/{id}/disable", "POST",
                "/api/v1/console-users/" + bViewer.userId() + "/disable", null));
        probes.add(new Probe("POST /api/v1/console-users/{id}/enable", "POST",
                "/api/v1/console-users/" + bViewer.userId() + "/enable", null));
        probes.add(new Probe("POST /api/v1/console-users/{id}/reset-sign-in", "POST",
                "/api/v1/console-users/" + b.userId() + "/reset-sign-in", null));
        // B's Local Servers: read, approve, reject, revoke.
        probes.add(new Probe("GET /api/v1/servers/{id}", "GET", "/api/v1/servers/" + bServerApproved.serverId, null));
        probes.add(new Probe("POST /api/v1/servers/{id}/approve", "POST",
                "/api/v1/servers/" + bServerPending.serverId + "/approve", null));
        probes.add(new Probe("POST /api/v1/servers/{id}/reject", "POST",
                "/api/v1/servers/" + bServerPending.serverId + "/reject", null));
        probes.add(new Probe("POST /api/v1/servers/{id}/revoke", "POST",
                "/api/v1/servers/" + bServerApproved.serverId + "/revoke", null));
        return probes;
    }

    /** Endpoints that list a tenant's rows. */
    private static final List<String> LISTS = List.of("GET /api/v1/devices", "GET /api/v1/enrollment-codes",
            "GET /api/v1/connections", "GET /api/v1/audit-events", "GET /api/v1/console-users", "GET /api/v1/servers");

    /** Endpoints with no ID and no list, and why each cannot cross tenants. */
    private static final Map<String, String> NO_TENANT_INPUT = new LinkedHashMap<>(Map.of(
            "GET /api/v1/auth/csrf", "returns no data",
            "POST /api/v1/auth/login", "the tenant comes from the user's own row; checked in loginNeverCrossesTenants",
            "GET /api/v1/auth/me", "about the signed-in user only; checked in loginNeverCrossesTenants",
            "POST /api/v1/auth/password", "changes the signed-in user only",
            "POST /api/v1/auth/mfa/setup", "changes the signed-in user only",
            "POST /api/v1/auth/mfa/confirm", "changes the signed-in user only",
            "POST /api/v1/enrollment-codes", "creates in the signed-in user's tenant; checked in "
                    + "whatAnAdministratorCreatesBelongsToTheirOwnTenant",
            "POST /api/device/v1/enroll", "the tenant comes from the enrollment code; checked in "
                    + "EnrollmentCodeTest.aCodeEnrollsOnlyIntoItsOwnTenant",
            "GET /api/device/v1/status", "about the signing device only; checked in devicesNeverSeeAnotherTenant",
            "GET /api/device/v1/config", "peers come from the device's own tenant; checked in "
                    + "devicesNeverSeeAnotherTenant"));

    static {
        // Map.of above holds at most ten entries.
        NO_TENANT_INPUT.put("POST /api/v1/console-users", "creates in the signed-in user's tenant; checked in "
                + "ConsoleUserTest.anOwnerAddsAUserWhoMustFinishSetup");
        NO_TENANT_INPUT.put("PUT /api/device/v1/endpoint", "changes the signing device's own row only; checked "
                + "in devicesNeverSeeAnotherTenant");
        NO_TENANT_INPUT.put("POST /api/server/v1/register", "the tenant comes from the server code; checked in "
                + "aServerRegistersOnlyIntoItsCodesTenant");
        NO_TENANT_INPUT.put("GET /api/server/v1/status", "about the signing server only; checked in "
                + "aServerRegistersOnlyIntoItsCodesTenant");
        NO_TENANT_INPUT.put("GET /api/server/v1/snapshot", "the signing server's own tenant only; checked in "
                + "aServerGetsOnlyItsOwnTenantsDeviceList");
        NO_TENANT_INPUT.put("GET /api/server/v1/snapshot/since/{version}", "a version is looked up in the signing "
                + "server's own tenant only; checked in aServerGetsOnlyItsOwnTenantsDeviceList");
        NO_TENANT_INPUT.put("GET /api/server/v1/snapshot/{version}/pages/{page}", "a version is looked up in the "
                + "signing server's own tenant only; checked in aServerGetsOnlyItsOwnTenantsDeviceList");
    }

    /** Slice 2.2: a Local Server's device list is its own tenant's, whatever version number it names. */
    @Test
    void aServerGetsOnlyItsOwnTenantsDeviceList() throws Exception {
        TestServer aServer = TestServer.approved(mvc, a, "a-list-server", now());
        JsonNode bList = signedPayload(bServerApproved.signedGet(mvc, "/api/server/v1/snapshot", now()));
        long bVersion = bList.get("snapshotVersion").asLong();
        assertThat(bList.toString()).contains(bApproved.deviceId.toString());

        // A's own list, then B's version number named in both version calls. The lists are inside the
        // signed payloads, so those are what is searched.
        List<String> answers = new ArrayList<>();
        answers.add(signedPayload(aServer.signedGet(mvc, "/api/server/v1/snapshot", now())).toString());
        answers.add(signedPayload(aServer.signedGet(mvc, "/api/server/v1/snapshot/since/" + bVersion, now())).toString());
        ResultActions page = aServer.signedGet(mvc, "/api/server/v1/snapshot/" + bVersion + "/pages/1", now());
        answers.add(page.andReturn().getResponse().getStatus() == 200 ? signedPayload(page).toString()
                : page.andExpect(status().isConflict()).andReturn().getResponse().getContentAsString());
        assertThat(answers.getFirst()).contains(aApproved.deviceId.toString()).contains(a.tenantId().toString());
        for (String answer : answers) {
            assertThat(answer).doesNotContain(bApproved.deviceId.toString()).doesNotContain(bApproved.wireguardPublicKey())
                    .doesNotContain(b.tenantId().toString()).doesNotContain(bServerApproved.serverId.toString());
        }
        // B's server, for its part, never gets A's devices.
        assertThat(bList.toString()).doesNotContain(aApproved.deviceId.toString()).doesNotContain(a.tenantId().toString());
    }

    /** The signed payload of a snapshot answer (a page or a "still current" statement), checked. */
    private static JsonNode signedPayload(ResultActions answer) throws Exception {
        String body = answer.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String header = new String(java.util.Base64.getUrlDecoder().decode(
                JSON_READER.readTree(body).get("snapshot").asString().split("\\.")[0]), java.nio.charset.StandardCharsets.UTF_8);
        return TestSigning.verifiedSnapshot(body, header.contains(SnapshotSigner.CURRENT_TYPE)
                ? SnapshotSigner.CURRENT_TYPE : SnapshotSigner.PAGE_TYPE);
    }

    private static final tools.jackson.databind.json.JsonMapper JSON_READER =
            tools.jackson.databind.json.JsonMapper.builder().build();

    @Test
    void anIdOfAnotherTenantIsNotFoundAndNothingChanges() throws Exception {
        String before = snapshotOf(b);
        for (Probe probe : probes()) {
            // What a made-up ID answers, from the same administrator.
            String missingPath = probe.path().replaceAll("[0-9a-f]{8}-[0-9a-f-]{27}", UUID.randomUUID().toString());
            Object missingBody = probe.body() == null ? null
                    : !probe.route().startsWith("POST /api/v1/connections") ? probe.body()
                    : Map.of("deviceAId", aApproved.deviceId.toString(), "deviceBId", UUID.randomUUID().toString());
            String missing = call(a.session(), probe.method(), missingPath, missingBody)
                    .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();

            String foreign = call(a.session(), probe.method(), probe.path(), probe.body())
                    .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
            assertThat(foreign).as(probe.route() + " must answer a foreign ID exactly like a missing one")
                    .isEqualTo(missing);
            assertThat(foreign).doesNotContain("b-pending").doesNotContain("b-approved")
                    .doesNotContain("b-server").doesNotContain(b.tenantId().toString());
        }
        assertThat(snapshotOf(b)).as("Tenant B's data after Tenant A's attempts").isEqualTo(before);
        // And B itself still can do all of it.
        b.session().perform(post("/api/v1/devices/" + bPending.deviceId + "/approve")).andExpect(status().isOk());
    }

    @Test
    void listsShowOnlyTheOwnTenant() throws Exception {
        for (String route : LISTS) {
            String path = route.substring(route.indexOf(' ') + 1);
            String seenByA = a.session().perform(get(path).param("limit", "200")).andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            assertThat(seenByA).as(route)
                    .doesNotContain(bPending.deviceId.toString()).doesNotContain(bApproved.deviceId.toString())
                    .doesNotContain(bApproved.wireguardPublicKey()).doesNotContain(bApproved.keyId())
                    .doesNotContain(bCodeId).doesNotContain(bConnectionId).doesNotContain("b-secret-label")
                    .doesNotContain("b-approved").doesNotContain(b.userId().toString())
                    .doesNotContain(b.email()).doesNotContain(bViewer.email())
                    .doesNotContain(bServerPending.serverId.toString()).doesNotContain(bServerApproved.keyId())
                    .doesNotContain("b-server").doesNotContain(b.tenantId().toString());
            // The same list is not empty for B, so the check above is not passing on an empty answer.
            String seenByB = b.session().perform(get(path).param("limit", "200")).andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            assertThat(json.readTree(seenByB).size()).as(route + " for B").isPositive();
            assertThat(seenByB).doesNotContain(aApproved.deviceId.toString()).doesNotContain(a.userId().toString());
        }
    }

    @Test
    void whatAnAdministratorCreatesBelongsToTheirOwnTenant() throws Exception {
        // A request cannot name a tenant: the field does not exist and is refused.
        a.session().perform(postJson("/api/v1/enrollment-codes", Map.of("tenantId", b.tenantId().toString())))
                .andExpect(status().isBadRequest());
        String id = body(a.session().perform(postJson("/api/v1/enrollment-codes", Map.of()))
                .andExpect(status().isCreated())).get("id").asString();
        assertThat(owner.sql("SELECT tenant_id FROM enrollment_codes WHERE id = :id").param("id", UUID.fromString(id))
                .query(UUID.class).single()).isEqualTo(a.tenantId());
    }

    @Test
    void loginNeverCrossesTenants() throws Exception {
        ConsoleSession s = signIn(a);
        JsonNode me = body(s.perform(get("/api/v1/auth/me")).andExpect(status().isOk()));
        assertThat(me.get("tenantId").asString()).isEqualTo(a.tenantId().toString());
        // A session of A stays a session of A whatever the request says.
        s.perform(get("/api/v1/devices").param("tenantId", b.tenantId().toString())
                        .header("X-Tenant-Id", b.tenantId().toString())).andExpect(status().isOk())
                .andExpect(r -> assertThat(r.getResponse().getContentAsString())
                        .doesNotContain(bApproved.deviceId.toString()));
    }

    @Test
    void devicesNeverSeeAnotherTenant() throws Exception {
        TestDevice aSecond = approved(a, "a-second");
        a.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", aApproved.deviceId.toString(),
                "deviceBId", aSecond.deviceId.toString()))).andExpect(status().isCreated());
        // Each tenant's device publishes an endpoint; only its own tenant's peers are told it.
        devicePut(aApproved, "/api/device/v1/endpoint", Map.of("endpoint", "198.51.100.7:51820"))
                .andExpect(status().isOk());
        devicePut(bApproved, "/api/device/v1/endpoint", Map.of("endpoint", "203.0.113.9:51820"))
                .andExpect(status().isOk());
        String config = config(aApproved).toString();   // the signed payload, checked as the device checks it
        assertThat(config).contains(aSecond.deviceId.toString()).contains(a.tenantId().toString())
                .doesNotContain(bApproved.deviceId.toString()).doesNotContain(bApproved.wireguardPublicKey())
                .doesNotContain(b.tenantId().toString()).doesNotContain("203.0.113.9");
        assertThat(config(aSecond).toString()).contains("198.51.100.7:51820")
                .doesNotContain("203.0.113.9").doesNotContain(b.tenantId().toString());
        // B's device stays where it put itself, and A's never touched it.
        assertThat(owner.sql("SELECT host(endpoint_address) FROM devices WHERE id = :d")
                .param("d", bApproved.deviceId).query(String.class).single()).isEqualTo("203.0.113.9");
        String statusOfA = deviceGet(aApproved, "/api/device/v1/status").andExpect(status().isOk()).andReturn()
                .getResponse().getContentAsString();
        assertThat(statusOfA).contains(a.tenantId().toString()).doesNotContain(b.tenantId().toString());
    }

    @Test
    void aServerRegistersOnlyIntoItsCodesTenant() throws Exception {
        // A's code registers a server into A, whatever else is known about B.
        TestServer aServer = TestServer.registered(mvc, a, "a-server", now());
        assertThat(owner.sql("SELECT tenant_id FROM servers WHERE id = :id").param("id", aServer.serverId)
                .query(UUID.class).single()).isEqualTo(a.tenantId());
        // A server learns only about itself.
        String statusOfA = aServer.signedGet(mvc, "/api/server/v1/status", now()).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(statusOfA).contains(a.tenantId().toString()).doesNotContain(b.tenantId().toString())
                .doesNotContain(bServerApproved.serverId.toString());
        // B's administrator cannot approve A's server; A's can.
        b.session().perform(post("/api/v1/servers/" + aServer.serverId + "/approve")).andExpect(status().isNotFound());
        a.session().perform(post("/api/v1/servers/" + aServer.serverId + "/approve")).andExpect(status().isOk());
    }

    @Test
    void everyEndpointHasACrossTenantCheck() {
        Set<String> registered = new TreeSet<>();
        handlers.getHandlerMethods().keySet().forEach(info -> {
            Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String pattern : info.getPatternValues()) {
                if (methods.isEmpty()) {
                    registered.add("* " + pattern);
                }
                methods.forEach(m -> registered.add(m.name() + " " + pattern));
            }
        });
        registered.removeIf(route -> route.endsWith(" /error")); // Spring Boot's error page: no data of ours

        Set<String> listed = new TreeSet<>(NO_TENANT_INPUT.keySet());
        listed.addAll(LISTS);
        probes().forEach(p -> listed.add(p.route()));

        Set<String> missing = new TreeSet<>(registered);
        missing.removeAll(listed);
        Set<String> unknown = new TreeSet<>(listed);
        unknown.removeAll(registered);
        assertThat(missing).as("endpoints with no cross-tenant check: add a probe here, or a reason why none is "
                + "needed").isEmpty();
        assertThat(unknown).as("entries for endpoints that do not exist").isEmpty();
    }

    private ResultActions call(ConsoleSession session, String method, String path, Object body) throws Exception {
        if ("GET".equals(method)) {
            return session.perform(get(path));
        }
        return session.perform(body == null ? post(path) : postJson(path, body));
    }

    /** Everything Tenant B owns that an administrator could change, as text. */
    private String snapshotOf(TestAdmin tenant) {
        StringBuilder sb = new StringBuilder();
        for (String table : List.of("devices", "enrollment_codes", "connections", "admin_users", "servers")) {
            sb.append(table).append('\n');
            owner.sql("SELECT to_jsonb(t)::text FROM " + table + " t WHERE tenant_id = :t ORDER BY id")
                    .param("t", tenant.tenantId()).query(String.class).list()
                    .forEach(row -> sb.append(row.replaceAll("\"last_seen_at\": [^,}]+", "")).append('\n'));
        }
        return sb.toString();
    }
}
