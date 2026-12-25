package com.smartaxus.vpn.local.registration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.local.support.ConsoleSession;
import com.smartaxus.vpn.local.support.FakeCloud;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestAdmin;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Slice 2.1 (D-SVPN-024), the Local Server's side: register with a server code, wait for approval,
 * follow Cloud's status, keep the last status through an outage, reset after a revocation. Cloud is
 * the stand-in {@link FakeCloud}, which checks the proof and every signed request as Cloud does.
 */
class RegistrationTest extends IntegrationTest {

    private static final String REGISTRATION = "/api/v1/registration";

    private final FakeCloud cloud = FakeCloud.get();
    /** The audit log is append-only and shared by all tests: each test looks only at lines after this one. */
    private long startSeq;

    @BeforeEach
    void noRegistration() {
        // The schema owner may delete; the API may not (V2).
        owner.sql("DELETE FROM registrations").update();
        cloud.reset();
        startSeq = owner.sql("SELECT coalesce(max(seq), 0) FROM audit_events").query(Long.class).single();
    }

    @Test
    void aServerRegistersWaitsAndIsApproved() throws Exception {
        TestAdmin admin = newOwner();
        JsonNode before = body(admin.session().perform(get(REGISTRATION)).andExpect(status().isOk()));
        assertThat(before.get("state").asString()).isEqualTo("NOT_REGISTERED");
        assertThat(before.get("cloudConfigured").asBoolean()).isTrue();
        String keyId = before.get("identityKeyId").asString();
        assertThat(keyId).hasSize(43);

        // As typed by a person: lower case, with spaces.
        JsonNode registered = body(admin.session().perform(postJson(REGISTRATION,
                Map.of("code", " abcd efgh-jkmn ", "serverName", "office-1"))).andExpect(status().isCreated()));
        assertThat(registered.get("state").asString()).isEqualTo("PENDING");
        assertThat(registered.get("serverId").asString()).isEqualTo(cloud.serverId.toString());
        assertThat(registered.get("tenantId").asString()).isEqualTo(cloud.tenantId.toString());
        assertThat(registered.get("identityKeyId").asString()).isEqualTo(keyId);
        assertThat(cloud.serverName).isEqualTo("office-1");
        assertThat(audit("REGISTRATION_REQUESTED", "SUCCESS")).containsExactly("ADMIN");

        // One registration at a time.
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "again")))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("already_registered"));
        assertThat(cloud.registrations).hasValue(1);

        // Approved in the Cloud console: the next check sees it.
        cloud.status = "APPROVED";
        admin.session().perform(post(REGISTRATION + "/check")).andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("APPROVED"))
                .andExpect(jsonPath("$.lastError").isEmpty());
        assertThat(auditDetail("REGISTRATION_STATUS_CHANGED", "to")).containsExactly("APPROVED");
        assertThat(cloud.refusals).as("what the stand-in refused: the proof or a token was wrong").isEmpty();
        // Nothing secret is stored: the code is in no column of any table.
        assertThat(owner.sql("SELECT count(*) FROM registrations r WHERE to_jsonb(r)::text ILIKE '%ABCDEFGHJKMN%'")
                .query(Long.class).single()).isZero();
        assertThat(owner.sql("SELECT count(*) FROM audit_events a WHERE to_jsonb(a)::text ILIKE '%ABCDEFGHJKMN%'")
                .query(Long.class).single()).isZero();
        assertThat(owner.sql("SELECT count(*) FROM audit_events a WHERE to_jsonb(a)::text ILIKE '%ABCD-EFGH%'")
                .query(Long.class).single()).isZero();
    }

    @Test
    void anOutageKeepsTheLastKnownStatus() throws Exception {
        TestAdmin admin = registered("outage-server");
        cloud.status = "APPROVED";
        String contact = body(admin.session().perform(post(REGISTRATION + "/check"))).get("lastContactAt").asString();

        cloud.down = true;
        clock.advance(java.time.Duration.ofMinutes(5));
        admin.session().perform(post(REGISTRATION + "/check")).andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("APPROVED"))
                .andExpect(jsonPath("$.lastError").value("cloud_unreachable"))
                .andExpect(jsonPath("$.lastContactAt").value(contact));
        // Local sign-in never needs Cloud (P2.1-10): an existing user signs in again, and a new user goes
        // through first sign-in (new password, authenticator), while Cloud cannot be reached.
        ConsoleSession again = signIn(admin);
        again.perform(get(REGISTRATION)).andExpect(status().isOk()).andExpect(jsonPath("$.state").value("APPROVED"));
        TestAdmin viewer = newUser("VIEWER");
        viewer.session().perform(get(REGISTRATION)).andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("APPROVED"));
        // Refusals that do not name this server's end change nothing either.
        cloud.down = false;
        cloud.failStatus = 401;
        cloud.failError = "token_expired";
        admin.session().perform(post(REGISTRATION + "/check"))
                .andExpect(jsonPath("$.state").value("APPROVED"))
                .andExpect(jsonPath("$.lastError").value("token_expired"));
        cloud.failStatus = 0;
        admin.session().perform(post(REGISTRATION + "/check"))
                .andExpect(jsonPath("$.state").value("APPROVED"))
                .andExpect(jsonPath("$.lastError").isEmpty());
    }

    @Test
    void aRevokedServerIsResetWithANewKeyAndRegistersAgain() throws Exception {
        TestAdmin admin = registered("revoked-server");
        String oldKey = body(admin.session().perform(get(REGISTRATION))).get("identityKeyId").asString();
        cloud.status = "APPROVED";
        admin.session().perform(post(REGISTRATION + "/check")).andExpect(jsonPath("$.state").value("APPROVED"));

        cloud.failStatus = 401;
        cloud.failError = "server_revoked";
        admin.session().perform(post(REGISTRATION + "/check")).andExpect(jsonPath("$.state").value("REVOKED"));
        int asked = cloud.statusRequests.get();
        admin.session().perform(post(REGISTRATION + "/check")).andExpect(jsonPath("$.state").value("REVOKED"));
        assertThat(cloud.statusRequests).as("a revoked server stops asking").hasValue(asked);

        JsonNode reset = body(admin.session().perform(post(REGISTRATION + "/reset")).andExpect(status().isOk()));
        assertThat(reset.get("state").asString()).isEqualTo("NOT_REGISTERED");
        assertThat(reset.get("identityKeyId").asString()).hasSize(43).isNotEqualTo(oldKey);
        assertThat(audit("REGISTRATION_RESET", "SUCCESS")).containsExactly("ADMIN");
        assertThat(auditDetail("IDENTITY_CREATED", "replaces")).containsExactly(oldKey);
        // The old registration stays, as a record.
        assertThat(owner.sql("SELECT count(*) FROM registrations WHERE reset_at IS NOT NULL").query(Long.class)
                .single()).isEqualTo(1);

        cloud.failStatus = 0;
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "replacement")))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.state").value("PENDING"));
        assertThat(cloud.refusals).isEmpty();
    }

    @Test
    void onlyARejectedOrRevokedRegistrationCanBeReset() throws Exception {
        TestAdmin admin = newOwner();
        admin.session().perform(post(REGISTRATION + "/reset")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("not_registered"));
        registered(admin, "pending-server");
        String key = body(admin.session().perform(get(REGISTRATION))).get("identityKeyId").asString();
        admin.session().perform(post(REGISTRATION + "/reset")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("registration_still_valid"));
        assertThat(body(admin.session().perform(get(REGISTRATION))).get("identityKeyId").asString()).isEqualTo(key);
    }

    @Test
    void cloudsRefusalsAreExplainedAndNothingIsStored() throws Exception {
        TestAdmin admin = newOwner();
        admin.session().perform(postJson(REGISTRATION, Map.of("code", "ZZZZ-ZZZZ-ZZZZ", "serverName", "office")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_server_code"));
        // Not even sent: it cannot be a code, or the name is not allowed.
        admin.session().perform(postJson(REGISTRATION, Map.of("code", "abc", "serverName", "office")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("validation_failed"));
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "bad/name")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("validation_failed"));
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "office",
                "privateKey", "nope"))).andExpect(status().isBadRequest());
        cloud.failStatus = 429;
        cloud.failError = "rate_limited"; // what Cloud's RateLimitedException answers
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "office")))
                .andExpect(status().isTooManyRequests());
        cloud.failStatus = 0;
        cloud.down = true;
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "office")))
                .andExpect(status().isBadGateway()).andExpect(jsonPath("$.error").value("cloud_unreachable"));

        assertThat(owner.sql("SELECT count(*) FROM registrations").query(Long.class).single()).isZero();
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events
                        WHERE action = 'REGISTRATION_REQUESTED' AND outcome = 'FAILURE' AND seq > :start
                        ORDER BY seq""").param("start", startSeq).query(String.class).list())
                .containsExactly("invalid_enrollment_code", "rate_limited", "cloud_unreachable");
    }

    @Test
    void aLostAnswerIsRecoveredFromCloud() throws Exception {
        TestAdmin admin = registered("lost-answer");
        UUID serverId = cloud.serverId;
        // The answer never arrived: Cloud has the server, this server has nothing.
        owner.sql("DELETE FROM registrations").update();
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "lost-answer")))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.state").value("PENDING"))
                .andExpect(jsonPath("$.serverId").value(serverId.toString()));
        assertThat(auditDetail("REGISTRATION_REQUESTED", "recovered")).containsExactly("true");
    }

    @Test
    void readOnlyRolesSeeTheRegistrationButChangeNothing() throws Exception {
        TestAdmin admin = registered("roles-server");
        for (String role : List.of("VIEWER", "AUDITOR")) {
            TestAdmin user = newUser(role);
            user.session().perform(get(REGISTRATION)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("PENDING"));
            user.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", "x")))
                    .andExpect(status().isForbidden());
            user.session().perform(post(REGISTRATION + "/check")).andExpect(status().isForbidden());
            user.session().perform(post(REGISTRATION + "/reset")).andExpect(status().isForbidden());
        }
        TestAdmin administrator = newUser("ADMIN");
        administrator.session().perform(post(REGISTRATION + "/check")).andExpect(status().isOk());
        admin.session().perform(get(REGISTRATION)).andExpect(jsonPath("$.state").value("PENDING"));
    }

    private TestAdmin registered(String name) throws Exception {
        return registered(newOwner(), name);
    }

    private TestAdmin registered(TestAdmin admin, String name) throws Exception {
        admin.session().perform(postJson(REGISTRATION, Map.of("code", FakeCloud.CODE, "serverName", name)))
                .andExpect(status().isCreated());
        return admin;
    }

    /** The actor type of each audit line of this test with this action and outcome. */
    private List<String> audit(String action, String outcome) {
        return owner.sql("SELECT actor_type FROM audit_events WHERE action = :a AND outcome = :o AND seq > :start "
                        + "ORDER BY seq")
                .param("a", action).param("o", outcome).param("start", startSeq).query(String.class).list();
    }

    /** One detail of each audit line of this test with this action that has it. */
    private List<String> auditDetail(String action, String detail) {
        return owner.sql("SELECT details->>:d FROM audit_events WHERE action = :a AND details->>:d IS NOT NULL AND seq > :start "
                        + "ORDER BY seq")
                .param("a", action).param("d", detail).param("start", startSeq).query(String.class).list();
    }
}
