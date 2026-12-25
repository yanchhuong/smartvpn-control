package com.smartaxus.vpn.local.devicelist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;

import com.smartaxus.vpn.local.support.FakeCloud;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestAdmin;
import com.smartaxus.vpn.local.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Slice 2.2 (D-SVPN-025, D-SVPN-026), the Local Server's side: fetch Cloud's signed device list, accept
 * only what verifies, keep the last good list through every failure, and show every status as UNKNOWN
 * once the list is past its time or this server is no longer approved. Cloud is the stand-in
 * {@link FakeCloud}, which signs as the contract says and can tamper with what it signs.
 */
class DeviceListTest extends IntegrationTest {

    private static final String LIST = "/api/v1/device-list";

    private final FakeCloud cloud = FakeCloud.get();
    private long startSeq;

    @BeforeEach
    void noRegistrationAndNoList() {
        owner.sql("DELETE FROM registrations").update();
        TestDatabase.clearDeviceList(owner);
        cloud.reset();
        cloud.clock = clock;
        startSeq = owner.sql("SELECT coalesce(max(seq), 0) FROM audit_events").query(Long.class).single();
    }

    @Test
    void anApprovedServerFetchesTheListKeepsItAndIsToldWhenNothingChanged() throws Exception {
        TestAdmin admin = newOwner();
        FakeCloud.Device a = cloud.newDevice("SALES-LAPTOP");
        FakeCloud.Device b = cloud.newDevice("OFFICE-PC");
        FakeCloud.Device gone = cloud.newDevice("OLD-LAPTOP").withStatus("REVOKED");
        cloud.devices = List.of(a, b, gone);
        cloud.connections = List.of(cloud.connect(a, b));

        // Pending: nothing is fetched.
        admin.session().perform(postJson("/api/v1/registration", Map.of("code", FakeCloud.CODE, "serverName", "hq")))
                .andExpect(status().isCreated());
        JsonNode pending = check(admin);
        assertThat(pending.get("current").asBoolean()).isFalse();
        assertThat(pending.get("notCurrentReason").asString()).isEqualTo("no_list");
        assertThat(cloud.snapshotRequests).hasValue(0);

        approve(admin);
        JsonNode list = check(admin);
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        assertThat(list.get("version").asLong()).isEqualTo(1000);
        assertThat(list.get("pageCount").asInt()).isEqualTo(1);
        assertThat(list.get("deviceCount").asInt()).isEqualTo(3);
        assertThat(list.get("connectionCount").asInt()).isEqualTo(1);
        assertThat(list.get("current").asBoolean()).isTrue();
        assertThat(list.get("notCurrentReason").isNull()).isTrue();
        assertThat(list.get("lastError").isNull()).isTrue();
        assertThat(list.get("keySetVersion").asLong()).isEqualTo(1);
        assertThat(Instant.parse(list.get("currentUntil").asString())).isEqualTo(now.plus(Duration.ofHours(72)));
        assertThat(cloud.refusals).as("the stand-in refused a token").isEmpty();

        JsonNode devices = body(admin.session().perform(get("/api/v1/devices")).andExpect(status().isOk()));
        assertThat(devices).hasSize(3);
        JsonNode first = find(devices, a.id());
        assertThat(first.get("name").asString()).isEqualTo("SALES-LAPTOP");
        assertThat(first.get("status").asString()).isEqualTo("APPROVED");
        assertThat(first.get("tunnelAddress").asString()).isEqualTo(a.tunnelAddress());
        assertThat(first.get("endpoint").asString()).isEqualTo(a.endpoint());
        assertThat(first.get("identityKeyId").asString()).isEqualTo(a.identityKeyId());
        assertThat(first.get("wireguardPublicKey").asString()).isEqualTo(a.wireguardPublicKey());
        assertThat(find(devices, gone.id()).get("status").asString()).isEqualTo("REVOKED");
        JsonNode connections = body(admin.session().perform(get("/api/v1/connections")).andExpect(status().isOk()));
        assertThat(connections).hasSize(1);
        assertThat(connections.get(0).get("deviceA").asString()).isEqualTo(a.id().toString());

        // Nothing changed: Cloud says so in a small signed statement, and the list lasts longer.
        clock.advance(Duration.ofHours(1));
        int before = cloud.snapshotRequests.get();
        JsonNode again = check(admin);
        assertThat(cloud.snapshotRequests.get() - before).isEqualTo(1);
        assertThat(again.get("version").asLong()).isEqualTo(1000);
        assertThat(Instant.parse(again.get("currentUntil").asString()))
                .isEqualTo(now.plus(Duration.ofHours(73)));
        assertThat(again.get("lastContactAt").isNull()).isFalse();
        // Routine fetches are not audited.
        assertThat(auditReasons("DEVICE_LIST_REFUSED")).isEmpty();
    }

    @Test
    void aNewVersionReplacesTheWholeList() throws Exception {
        TestAdmin admin = approved();
        FakeCloud.Device a = cloud.newDevice("A");
        FakeCloud.Device b = cloud.newDevice("B");
        cloud.devices = List.of(a, b);
        cloud.connections = List.of(cloud.connect(a, b));
        check(admin);

        FakeCloud.Device c = cloud.newDevice("C");
        cloud.devices = List.of(a.withStatus("REVOKED"), c);
        cloud.connections = List.of();
        cloud.snapshotVersion = 1001;
        JsonNode list = check(admin);
        assertThat(list.get("version").asLong()).isEqualTo(1001);
        assertThat(list.get("deviceCount").asInt()).isEqualTo(2);
        JsonNode devices = body(admin.session().perform(get("/api/v1/devices")));
        assertThat(ids(devices)).containsExactlyInAnyOrder(a.id().toString(), c.id().toString());
        assertThat(find(devices, a.id()).get("status").asString()).isEqualTo("REVOKED");
        assertThat(body(admin.session().perform(get("/api/v1/connections")))).isEmpty();
    }

    @Test
    void aLongListComesInPagesAndIsReadInPages() throws Exception {
        TestAdmin admin = approved();
        cloud.pageSize = 2;
        List<FakeCloud.Device> devices = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            devices.add(cloud.newDevice("PC-" + i));
        }
        cloud.devices = devices;
        cloud.connections = List.of(cloud.connect(devices.get(0), devices.get(4)),
                cloud.connect(devices.get(1), devices.get(3)), cloud.connect(devices.get(2), devices.get(3)));
        JsonNode list = check(admin);
        assertThat(list.get("pageCount").asInt()).isEqualTo(3);
        assertThat(list.get("deviceCount").asInt()).isEqualTo(5);
        assertThat(list.get("connectionCount").asInt()).isEqualTo(3);
        assertThat(cloud.snapshotRequests).hasValue(3);

        // The local API pages too, in ID order.
        JsonNode p1 = body(admin.session().perform(get("/api/v1/devices").param("limit", "2")));
        String after = p1.get(1).get("id").asString();
        JsonNode p2 = body(admin.session().perform(get("/api/v1/devices").param("limit", "2").param("after", after)));
        JsonNode p3 = body(admin.session().perform(get("/api/v1/devices").param("limit", "2")
                .param("after", p2.get(1).get("id").asString())));
        List<String> all = new ArrayList<>();
        all.addAll(ids(p1));
        all.addAll(ids(p2));
        all.addAll(ids(p3));
        assertThat(all).hasSize(5).doesNotHaveDuplicates().isSorted();
        admin.session().perform(get("/api/v1/devices").param("limit", "0")).andExpect(status().isBadRequest());
        admin.session().perform(get("/api/v1/devices").param("limit", "501")).andExpect(status().isBadRequest());
        admin.session().perform(get("/api/v1/connections").param("after", "not-an-id"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void whatDoesNotVerifyIsRefusedAndTheSavedListStaysAsItWas() throws Exception {
        TestAdmin admin = approved();
        FakeCloud.Device a = cloud.newDevice("A");
        FakeCloud.Device b = cloud.newDevice("B");
        cloud.devices = List.of(a, b);
        check(admin);
        // Cloud now has a newer version; each case below spoils it in one way.
        cloud.devices = List.of(a, b, cloud.newDevice("C"));
        cloud.snapshotVersion = 1001;

        List<String> expected = new ArrayList<>();
        refused(admin, expected, "snapshot_wrong_type", () -> cloud.typeOverride = "svpn-config+jws");
        refused(admin, expected, "snapshot_key_unknown", () -> cloud.signWithConfigKey = true);
        refused(admin, expected, "key_set_not_trusted", () -> cloud.keySet = cloud.keySetSignedByAnotherRoot(2));
        refused(admin, expected, "snapshot_other_server", () -> tamper(p -> put(p, "serverId", UUID.randomUUID().toString())));
        refused(admin, expected, "snapshot_other_tenant", () -> tamper(p -> put(p, "tenantId", UUID.randomUUID().toString())));
        refused(admin, expected, "snapshot_malformed", () -> tamper(p -> put(p, "note", "an extra field")));
        refused(admin, expected, "snapshot_older", () -> tamper(p -> put(p, "snapshotVersion", 999L)));
        refused(admin, expected, "snapshot_bad_times", () -> cloud.snapshotLifetime = Duration.ofDays(8));
        refused(admin, expected, "snapshot_bad_signature", () -> cloud.typeOverride = null);
        // A page of another version among this version's pages.
        refused(admin, expected, "snapshot_mixed_versions", () -> {
            cloud.pageSize = 1;
            tamper(p -> ((Integer) p.get("page")) == 2 ? put(p, "snapshotVersion", 1002L) : p);
        });
        // Page 1 says there are two pages; Cloud has one: the second cannot be fetched.
        refused(admin, expected, "page_not_found", () -> tamper(p -> put(p, "pageCount", 2)));
        refused(admin, expected, "snapshot_unknown_device",
                () -> cloud.connections = List.of(cloud.connect(a, cloud.newDevice("NOT-IN-THE-LIST"))));
        // More than 1 MiB is not read.
        refused(admin, expected, "cloud_bad_answer", () -> cloud.rawSnapshotAnswer =
                ("{\"keySet\":\"x\",\"snapshot\":\"" + "A".repeat(1024 * 1024) + "\"}").getBytes(StandardCharsets.US_ASCII));

        // Each reason is audited once; failures that are only Cloud's answers (a missing page, a bad
        // answer) are not about what Cloud signed... but they are refusals too, so check the list.
        assertThat(auditReasons("DEVICE_LIST_REFUSED")).containsExactlyElementsOf(expected.stream()
                .filter(r -> !r.equals("page_not_found") && !r.equals("cloud_bad_answer")).toList());

        // Once Cloud sends a good list again, it is taken.
        JsonNode good = check(admin);
        assertThat(good.get("version").asLong()).isEqualTo(1001);
        assertThat(good.get("deviceCount").asInt()).isEqualTo(3);
        assertThat(good.get("lastError").isNull()).isTrue();
    }

    @Test
    void anOlderOrChangedKeySetIsRefused() throws Exception {
        TestAdmin admin = approved();
        cloud.devices = List.of(cloud.newDevice("A"));
        cloud.keySet = cloud.keySet(2);
        assertThat(check(admin).get("keySetVersion").asLong()).isEqualTo(2);
        cloud.snapshotVersion = 1001;

        cloud.keySet = cloud.keySet(1);
        JsonNode older = check(admin);
        assertThat(older.get("lastError").asString()).isEqualTo("key_set_older");
        assertThat(older.get("version").asLong()).isEqualTo(1000);
        // Another key set under the version held: refused too.
        cloud.keySet = cloud.keySet(2);
        assertThat(check(admin).get("lastError").asString()).isEqualTo("key_set_changed");
        cloud.keySet = cloud.keySet(3);
        JsonNode newer = check(admin);
        assertThat(newer.get("keySetVersion").asLong()).isEqualTo(3);
        assertThat(newer.get("version").asLong()).isEqualTo(1001);
        assertThat(auditReasons("DEVICE_LIST_REFUSED")).containsExactly("key_set_older", "key_set_changed");
    }

    @Test
    void pastItsTimeEveryStatusReadsUnknownUntilCloudIsReachedAgain() throws Exception {
        TestAdmin admin = approved();
        FakeCloud.Device a = cloud.newDevice("A");
        cloud.devices = List.of(a);
        check(admin);

        cloud.down = true;
        clock.advance(Duration.ofHours(71));
        JsonNode stillGood = check(admin);
        assertThat(stillGood.get("current").asBoolean()).isTrue();
        assertThat(stillGood.get("lastError").asString()).isEqualTo("cloud_unreachable");
        clock.advance(Duration.ofHours(1).plusSeconds(1));
        JsonNode expired = check(admin);
        assertThat(expired.get("current").asBoolean()).isFalse();
        assertThat(expired.get("notCurrentReason").asString()).isEqualTo("expired");
        JsonNode device = body(admin.session().perform(get("/api/v1/devices"))).get(0);
        assertThat(device.get("status").asString()).isEqualTo("UNKNOWN");
        assertThat(device.get("lastKnownStatus").asString()).isEqualTo("APPROVED");
        check(admin);
        assertThat(auditReasons("DEVICE_LIST_NOT_CURRENT")).containsExactly("expired");

        // Cloud again: the same version, still current, and the statuses come back.
        cloud.down = false;
        JsonNode back = check(admin);
        assertThat(back.get("current").asBoolean()).isTrue();
        assertThat(back.get("version").asLong()).isEqualTo(1000);
        assertThat(body(admin.session().perform(get("/api/v1/devices"))).get(0).get("status").asString())
                .isEqualTo("APPROVED");
        assertThat(owner.sql("SELECT not_current_since FROM device_list").query(Instant.class).optional())
                .isEmpty();
    }

    @Test
    void aRevokedServerShowsUnknownAndAResetForgetsTheList() throws Exception {
        TestAdmin admin = approved();
        cloud.devices = List.of(cloud.newDevice("A"));
        check(admin);

        cloud.status = "REVOKED";
        admin.session().perform(post("/api/v1/registration/check")).andExpect(jsonPath("$.state").value("REVOKED"));
        int before = cloud.snapshotRequests.get();
        JsonNode list = check(admin);
        assertThat(cloud.snapshotRequests.get()).as("a revoked server does not fetch").isEqualTo(before);
        assertThat(list.get("current").asBoolean()).isFalse();
        assertThat(list.get("notCurrentReason").asString()).isEqualTo("server_not_approved");
        assertThat(body(admin.session().perform(get("/api/v1/devices"))).get(0).get("status").asString())
                .isEqualTo("UNKNOWN");
        assertThat(auditReasons("DEVICE_LIST_NOT_CURRENT")).containsExactly("server_not_approved");

        admin.session().perform(post("/api/v1/registration/reset")).andExpect(status().isOk());
        JsonNode cleared = body(admin.session().perform(get(LIST)));
        assertThat(cleared.get("version").isNull()).isTrue();
        assertThat(cleared.get("notCurrentReason").asString()).isEqualTo("no_list");
        assertThat(body(admin.session().perform(get("/api/v1/devices")))).isEmpty();
        // The key set is the same for every tenant: it stays.
        assertThat(cleared.get("keySetVersion").asLong()).isEqualTo(1);
    }

    @Test
    void readOnlyRolesReadTheListButCannotFetch() throws Exception {
        TestAdmin admin = approved();
        cloud.devices = List.of(cloud.newDevice("A"));
        check(admin);
        for (String role : List.of("AUDITOR", "VIEWER")) {
            TestAdmin user = newUser(role);
            user.session().perform(get(LIST)).andExpect(status().isOk());
            user.session().perform(get("/api/v1/devices")).andExpect(status().isOk());
            user.session().perform(get("/api/v1/connections")).andExpect(status().isOk());
            user.session().perform(post(LIST + "/check")).andExpect(status().isForbidden());
        }
    }

    // ---- Helpers -----------------------------------------------------------------------------------

    private TestAdmin approved() throws Exception {
        TestAdmin admin = newOwner();
        admin.session().perform(postJson("/api/v1/registration", Map.of("code", FakeCloud.CODE, "serverName", "hq")))
                .andExpect(status().isCreated());
        approve(admin);
        return admin;
    }

    private void approve(TestAdmin admin) throws Exception {
        cloud.status = "APPROVED";
        admin.session().perform(post("/api/v1/registration/check")).andExpect(jsonPath("$.state").value("APPROVED"));
    }

    private JsonNode check(TestAdmin admin) throws Exception {
        return body(admin.session().perform(post(LIST + "/check")).andExpect(status().isOk()));
    }

    /** Spoils Cloud's next answer, checks it is refused for {@code reason} and changes nothing, then undoes it. */
    private void refused(TestAdmin admin, List<String> expected, String reason, Runnable spoil) throws Exception {
        String devicesBefore = body(admin.session().perform(get("/api/v1/devices"))).toString();
        spoil.run();
        JsonNode list = check(admin);
        assertThat(list.get("lastError").asString()).as(reason).isEqualTo(reason);
        assertThat(list.get("version").asLong()).as(reason).isEqualTo(1000);
        assertThat(list.get("current").asBoolean()).as(reason).isTrue();
        assertThat(body(admin.session().perform(get("/api/v1/devices"))).toString()).as(reason).isEqualTo(devicesBefore);
        expected.add(reason);
        cloud.typeOverride = null;
        cloud.signWithConfigKey = false;
        cloud.keySet = cloud.keySet(1);
        cloud.tamper = null;
        cloud.snapshotLifetime = Duration.ofHours(72);
        cloud.pageSize = 1000;
        cloud.rawSnapshotAnswer = null;
        if (reason.equals("snapshot_unknown_device")) {
            cloud.connections = List.of();
        }
    }

    private void tamper(UnaryOperator<Map<String, Object>> change) {
        cloud.tamper = change;
    }

    private static Map<String, Object> put(Map<String, Object> payload, String field, Object value) {
        payload.put(field, value);
        return payload;
    }

    private List<String> auditReasons(String action) {
        return owner.sql("SELECT reason FROM audit_events WHERE action = :a AND seq > :start ORDER BY seq")
                .param("a", action).param("start", startSeq).query(String.class).list();
    }

    private static JsonNode find(JsonNode list, UUID id) {
        for (JsonNode n : list) {
            if (n.get("id").asString().equals(id.toString())) {
                return n;
            }
        }
        throw new AssertionError("no " + id);
    }

    private static List<String> ids(JsonNode list) {
        List<String> ids = new ArrayList<>();
        list.forEach(n -> ids.add(n.get("id").asString()));
        return ids;
    }
}
