package com.smartaxus.vpn.cloud.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.auth.Base32;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;

/**
 * S3-07: code creation, enrollment request, approval, rejection and revocation are each recorded
 * with actor, tenant, target, time and outcome, without secret values, and the application cannot
 * change or delete what it recorded.
 */
class AuditTest extends IntegrationTest {

    /** The application's own database connection, as the limited role. */
    @Autowired
    private JdbcClient jdbc;

    @Test
    void theLifecycleOfADeviceIsRecordedWithoutSecrets() throws Exception {
        TestAdmin admin = newTenant("Audit");
        Instant start = now();

        JsonNode createdCode = body(admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of()))
                .andExpect(status().isCreated()));
        String code = createdCode.get("code").asString();
        UUID codeId = UUID.fromString(createdCode.get("id").asString());

        TestDevice kept = new TestDevice("kept");
        Map<String, Object> enrollBody = kept.enrollBody(code, now());
        kept.deviceId = UUID.fromString(body(enroll(kept, enrollBody).andExpect(status().isCreated()))
                .get("deviceId").asString());
        TestDevice turnedAway = enrolled(admin, "turned-away");

        admin.session().perform(post("/api/v1/devices/" + kept.deviceId + "/approve")).andExpect(status().isOk());
        admin.session().perform(post("/api/v1/devices/" + turnedAway.deviceId + "/reject"))
                .andExpect(status().isOk());
        String token = kept.token("GET", "/api/device/v1/config", now());
        deviceGet(kept, "/api/device/v1/config", token).andExpect(status().isOk());
        admin.session().perform(post("/api/v1/devices/" + kept.deviceId + "/revoke")).andExpect(status().isOk());
        // A refused decision is recorded too.
        admin.session().perform(post("/api/v1/devices/" + kept.deviceId + "/approve"))
                .andExpect(status().isConflict());

        // Through the API, newest first.
        JsonNode events = body(admin.session().perform(get("/api/v1/audit-events").param("limit", "200"))
                .andExpect(status().isOk()));
        record Line(String action, String outcome, String actorType, String actorId, String targetType,
                String targetId, String reason) {
        }
        List<Line> lines = events.valueStream().map(e -> new Line(e.get("action").asString(),
                e.get("outcome").asString(), e.get("actorType").asString(), text(e, "actorId"),
                text(e, "targetType"), text(e, "targetId"), text(e, "reason"))).toList();
        String adminId = admin.userId().toString();
        assertThat(lines).contains(
                new Line("ENROLLMENT_CODE_CREATED", "SUCCESS", "ADMIN", adminId, "ENROLLMENT_CODE",
                        codeId.toString(), null),
                new Line("DEVICE_ENROLLMENT_REQUESTED", "SUCCESS", "DEVICE", kept.deviceId.toString(), "DEVICE",
                        kept.deviceId.toString(), null),
                new Line("DEVICE_APPROVED", "SUCCESS", "ADMIN", adminId, "DEVICE", kept.deviceId.toString(), null),
                new Line("DEVICE_REJECTED", "SUCCESS", "ADMIN", adminId, "DEVICE",
                        turnedAway.deviceId.toString(), null),
                new Line("DEVICE_REVOKED", "SUCCESS", "ADMIN", adminId, "DEVICE", kept.deviceId.toString(), null),
                new Line("DEVICE_APPROVED", "FAILURE", "ADMIN", adminId, "DEVICE", kept.deviceId.toString(),
                        "device_not_pending"));
        // Every line has its time, and they are in order.
        long previous = Long.MAX_VALUE;
        for (JsonNode e : events) {
            assertThat(Instant.parse(e.get("occurredAt").asString())).isAfterOrEqualTo(start.minusSeconds(120));
            assertThat(e.get("seq").asLong()).isLessThan(previous);
            previous = e.get("seq").asLong();
        }
        // Reading further back with "before".
        long third = events.get(2).get("seq").asLong();
        JsonNode older = body(admin.session().perform(get("/api/v1/audit-events").param("limit", "2")
                .param("before", Long.toString(third))).andExpect(status().isOk()));
        assertThat(older.size()).isEqualTo(2);
        assertThat(older.get(0).get("seq").asLong()).isEqualTo(events.get(3).get("seq").asLong());

        // In the database every row of the tenant carries the tenant, and none carries a secret.
        List<String> rows = owner.sql("SELECT to_jsonb(a)::text FROM audit_events a WHERE tenant_id = :t")
                .param("t", admin.tenantId()).query(String.class).list();
        assertThat(rows).hasSizeGreaterThanOrEqualTo(lines.size());
        String all = String.join("\n", rows);
        assertThat(all).doesNotContain(code).doesNotContain(code.replace("-", ""))
                .doesNotContain(admin.password()).doesNotContain(Base32.encode(admin.mfaSecret()))
                .doesNotContain(token).doesNotContain(token.substring(token.lastIndexOf('.') + 1))
                .doesNotContain((String) enrollBody.get("proof"))
                .doesNotContain(kept.identityPublicKey()).doesNotContain(kept.wireguardPublicKey());
    }

    @Test
    void theApplicationCannotChangeOrDeleteWhatItRecorded() throws Exception {
        TestAdmin admin = newTenant("Audit locked");
        long before = owner.sql("SELECT count(*) FROM audit_events WHERE tenant_id = :t")
                .param("t", admin.tenantId()).query(Long.class).single();
        assertThat(before).isPositive();
        assertThatThrownBy(() -> jdbc.sql("UPDATE audit_events SET outcome = 'FAILURE' WHERE tenant_id = :t")
                .param("t", admin.tenantId()).update()).rootCause().hasMessageContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_events WHERE tenant_id = :t")
                .param("t", admin.tenantId()).update()).rootCause().hasMessageContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("TRUNCATE audit_events").update())
                .rootCause().hasMessageContaining("permission denied");
        assertThat(owner.sql("SELECT count(*) FROM audit_events WHERE tenant_id = :t")
                .param("t", admin.tenantId()).query(Long.class).single()).isEqualTo(before);
    }

    @Test
    void aChangeAndItsAuditLineAreCommittedTogether() throws Exception {
        TestAdmin admin = newTenant("Audit atomic");
        TestDevice device = enrolled(admin, "atomic");
        // Every approved device has an approval line, every code a creation line: none without the other.
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve")).andExpect(status().isOk());
        assertThat(owner.sql("""
                        SELECT count(*) FROM devices d
                        WHERE d.tenant_id = :t AND d.status = 'APPROVED' AND NOT EXISTS (
                            SELECT 1 FROM audit_events a
                            WHERE a.action = 'DEVICE_APPROVED' AND a.outcome = 'SUCCESS' AND a.target_id = d.id
                              AND a.tenant_id = d.tenant_id AND a.actor_id = d.decided_by)""")
                .param("t", admin.tenantId()).query(Long.class).single()).isZero();
        assertThat(owner.sql("""
                        SELECT count(*) FROM enrollment_codes c
                        WHERE NOT EXISTS (SELECT 1 FROM audit_events a
                                          WHERE a.action = 'ENROLLMENT_CODE_CREATED' AND a.target_id = c.id
                                            AND a.tenant_id = c.tenant_id AND a.actor_id = c.created_by)
                          AND c.created_by IN (SELECT id FROM admin_users WHERE email NOT LIKE 'rules-%')""")
                .query(Long.class).single()).isZero();
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asString();
    }
}
