package com.smartaxus.vpn.local.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.local.auth.Base32;
import com.smartaxus.vpn.local.support.ConsoleSession;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestAdmin;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;

/**
 * Sign-in, sign-out and every change to a local user are recorded with actor, target, time and
 * outcome, without secret values, and the application cannot change or delete what it recorded.
 */
class AuditTest extends IntegrationTest {

    /** The application's own database connection, as the limited role. */
    @Autowired
    private JdbcClient jdbc;

    @Test
    void signInAndLocalUserChangesAreRecordedWithoutSecrets() throws Exception {
        TestAdmin admin = newOwner();
        Instant start = now();

        // A failed and a successful sign-in, and a sign-in with an email nobody has.
        clock.advance(Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), "not the password!", null)))
                .andExpect(status().isUnauthorized());
        browser().perform(postJson("/api/v1/auth/login", loginBody(uniqueEmail("nobody"), "a password", null)))
                .andExpect(status().isUnauthorized());
        ConsoleSession s = browser();
        s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, code(admin.mfaSecret()))))
                .andExpect(status().isOk());

        // A local user's whole life.
        JsonNode created = body(s.perform(postJson("/api/v1/local-users", Map.of("email", uniqueEmail("audited"),
                "role", "VIEWER"))).andExpect(status().isCreated()));
        String temporary = created.get("temporaryPassword").asString();
        UUID user = UUID.fromString(created.get("user").get("id").asString());
        s.perform(postJson("/api/v1/local-users/" + user + "/role", Map.of("role", "AUDITOR")))
                .andExpect(status().isOk());
        s.perform(post("/api/v1/local-users/" + user + "/disable")).andExpect(status().isOk());
        s.perform(post("/api/v1/local-users/" + user + "/enable")).andExpect(status().isOk());
        String resetPassword = body(s.perform(post("/api/v1/local-users/" + user + "/reset-sign-in"))
                .andExpect(status().isOk())).get("temporaryPassword").asString();
        // A refused change is recorded too.
        s.perform(post("/api/v1/local-users/" + admin.userId() + "/disable")).andExpect(status().isConflict());

        // Through the API, newest first.
        JsonNode events = body(s.perform(get("/api/v1/audit-events").param("limit", "200"))
                .andExpect(status().isOk()));
        record Line(String action, String outcome, String actorType, String actorId, String targetType,
                String targetId, String reason) {
        }
        List<Line> lines = events.valueStream().map(e -> new Line(e.get("action").asString(),
                e.get("outcome").asString(), e.get("actorType").asString(), text(e, "actorId"),
                text(e, "targetType"), text(e, "targetId"), text(e, "reason"))).toList();
        String adminId = admin.userId().toString();
        String userId = user.toString();
        assertThat(lines).contains(
                new Line("LOCAL_USER_CREATED", "SUCCESS", "OPERATOR", null, "LOCAL_USER", adminId, null),
                new Line("PASSWORD_CHANGED", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", adminId, null),
                new Line("MFA_ENABLED", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", adminId, null),
                new Line("LOGIN", "FAILURE", "ADMIN", adminId, "LOCAL_USER", adminId, "bad_password"),
                new Line("LOGIN", "FAILURE", "ANONYMOUS", null, null, null, "unknown_user"),
                new Line("LOGIN", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", adminId, null),
                new Line("LOCAL_USER_CREATED", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", userId, null),
                new Line("LOCAL_USER_ROLE_CHANGED", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", userId, null),
                new Line("LOCAL_USER_DISABLED", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", userId, null),
                new Line("LOCAL_USER_ENABLED", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", userId, null),
                new Line("LOCAL_USER_SIGN_IN_RESET", "SUCCESS", "ADMIN", adminId, "LOCAL_USER", userId, null),
                new Line("LOCAL_USER_DISABLED", "FAILURE", "ADMIN", adminId, "LOCAL_USER", adminId, "own_account"));
        // Every line has its time, and they are in order. (Only this test's own lines are compared with
        // its clock: other tests and the operator commands write with other clocks.)
        long previous = Long.MAX_VALUE;
        for (JsonNode e : events) {
            Instant at = Instant.parse(e.get("occurredAt").asString());
            if (adminId.equals(text(e, "actorId"))) {
                assertThat(at).isAfterOrEqualTo(start).isBeforeOrEqualTo(now());
            }
            assertThat(e.get("seq").asLong()).isLessThan(previous);
            previous = e.get("seq").asLong();
        }
        // Reading further back with "before".
        long third = events.get(2).get("seq").asLong();
        JsonNode older = body(s.perform(get("/api/v1/audit-events").param("limit", "2")
                .param("before", Long.toString(third))).andExpect(status().isOk()));
        assertThat(older.size()).isEqualTo(2);
        assertThat(older.get(0).get("seq").asLong()).isEqualTo(events.get(3).get("seq").asLong());

        // In the database no line carries a secret.
        String all = String.join("\n", owner.sql("SELECT to_jsonb(a)::text FROM audit_events a")
                .query(String.class).list());
        assertThat(all).doesNotContain(admin.password()).doesNotContain("not the password!")
                .doesNotContain(Base32.encode(admin.mfaSecret())).doesNotContain(temporary)
                .doesNotContain(resetPassword).doesNotContain(admin.email());
    }

    @Test
    void theApplicationCannotChangeOrDeleteWhatItRecorded() throws Exception {
        TestAdmin admin = newOwner();
        long before = owner.sql("SELECT count(*) FROM audit_events WHERE actor_id = :a")
                .param("a", admin.userId()).query(Long.class).single();
        assertThat(before).isPositive();
        assertThatThrownBy(() -> jdbc.sql("UPDATE audit_events SET outcome = 'FAILURE' WHERE actor_id = :a")
                .param("a", admin.userId()).update()).rootCause().hasMessageContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_events WHERE actor_id = :a")
                .param("a", admin.userId()).update()).rootCause().hasMessageContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("TRUNCATE audit_events").update())
                .rootCause().hasMessageContaining("permission denied");
        assertThat(owner.sql("SELECT count(*) FROM audit_events WHERE actor_id = :a")
                .param("a", admin.userId()).query(Long.class).single()).isEqualTo(before);
    }

    @Test
    void aChangeAndItsAuditLineAreCommittedTogether() throws Exception {
        TestAdmin admin = newOwner();
        for (String role : List.of("ADMIN", "AUDITOR", "VIEWER")) {
            admin.session().perform(postJson("/api/v1/local-users", Map.of("email", uniqueEmail("atomic"), "role",
                    role))).andExpect(status().isCreated());
        }
        // Every local user added in the dashboard has its creation line, by the user who added them.
        assertThat(owner.sql("""
                        SELECT count(*) FROM admin_users u
                        WHERE u.created_by IS NOT NULL AND NOT EXISTS (
                            SELECT 1 FROM audit_events a
                            WHERE a.action = 'LOCAL_USER_CREATED' AND a.outcome = 'SUCCESS' AND a.target_id = u.id
                              AND a.actor_id = u.created_by)""")
                .query(Long.class).single()).isZero();
        assertThat(owner.sql("SELECT count(*) FROM admin_users WHERE created_by IS NOT NULL").query(Long.class)
                .single()).isEqualTo(3);
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asString();
    }
}
