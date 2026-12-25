package com.smartaxus.vpn.cloud.enrollment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** S3-01: an enrollment code is single-use, short-lived, bound to the tenant, shown once, stored as a hash. */
class EnrollmentCodeTest extends IntegrationTest {

    @Test
    void aCodeIsShownOnceAndStoredOnlyAsAHash() throws Exception {
        TestAdmin admin = newTenant("Codes");
        JsonNode created = body(admin.session().perform(postJson("/api/v1/enrollment-codes",
                Map.of("label", "Front desk PC"))).andExpect(status().isCreated()));
        String code = created.get("code").asString();
        UUID id = UUID.fromString(created.get("id").asString());
        assertThat(code).matches("[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}(-[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}){2}");
        assertThat(Duration.between(now(), Instant.parse(created.get("expiresAt").asString())))
                .isEqualTo(Duration.ofMinutes(15));

        // Stored: the SHA-256 of the code, the tenant, and who made it. The code itself is nowhere.
        String normalized = code.replace("-", "");
        Map<String, Object> row = owner.sql("SELECT * FROM enrollment_codes WHERE id = :id").param("id", id).query()
                .singleRow();
        assertThat(row.get("tenant_id")).isEqualTo(admin.tenantId());
        assertThat(row.get("created_by")).isEqualTo(admin.userId());
        assertThat(HexFormat.of().formatHex((byte[]) row.get("code_hash")))
                .isEqualTo(HexFormat.of().formatHex(EnrollmentCodes.hash(normalized)));
        assertThat(row.toString()).doesNotContain(code).doesNotContain(normalized);
        assertThat(owner.sql("""
                        SELECT count(*) FROM audit_events
                        WHERE details::text LIKE :c1 OR details::text LIKE :c2 OR reason LIKE :c1 OR reason LIKE :c2""")
                .param("c1", "%" + code + "%").param("c2", "%" + normalized + "%").query(Long.class).single())
                .isZero();

        // Listing it later shows that it exists, never the code or its hash.
        String listed = admin.session().perform(get("/api/v1/enrollment-codes")).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(id.toString()))
                .andExpect(jsonPath("$[0].label").value("Front desk PC"))
                .andExpect(jsonPath("$[0].status").value("ACTIVE"))
                .andExpect(jsonPath("$[0].code").doesNotExist())
                .andExpect(jsonPath("$[0].codeHash").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        assertThat(listed).doesNotContain(code).doesNotContain(normalized);
    }

    @Test
    void aCodeWorksOnce() throws Exception {
        TestAdmin admin = newTenant("Single use");
        String code = newCode(admin);
        TestDevice first = new TestDevice("first");
        TestDevice second = new TestDevice("second");
        enroll(first, first.enrollBody(code, now())).andExpect(status().isCreated());
        enroll(second, second.enrollBody(code, now())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_enrollment_code"));
        admin.session().perform(get("/api/v1/enrollment-codes")).andExpect(jsonPath("$[0].status").value("USED"));
        assertThat(devicesOf(admin)).hasSize(1);
    }

    @Test
    void ofTwoRequestsAtTheSameMomentOnlyOneGetsTheCode() throws Exception {
        TestAdmin admin = newTenant("Race");
        String code = newCode(admin);
        List<TestDevice> devices = List.of(new TestDevice("racer-1"), new TestDevice("racer-2"),
                new TestDevice("racer-3"), new TestDevice("racer-4"));
        List<Integer> statuses = devices.parallelStream().map(d -> {
            try {
                return enroll(d, d.enrollBody(code, now())).andReturn().getResponse().getStatus();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }).sorted().toList();
        assertThat(statuses).containsExactly(201, 403, 403, 403);
        assertThat(devicesOf(admin)).hasSize(1);
    }

    @Test
    void aCodeExpires() throws Exception {
        TestAdmin admin = newTenant("Expiry");
        String code = newCode(admin);
        clock.advance(Duration.ofMinutes(15));
        TestDevice device = new TestDevice("late");
        enroll(device, device.enrollBody(code, now())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_enrollment_code"));
        admin.session().perform(get("/api/v1/enrollment-codes")).andExpect(jsonPath("$[0].status").value("EXPIRED"));
        assertThat(devicesOf(admin)).isEmpty();
    }

    @Test
    void aCodeCanBeRevokedBeforeUse() throws Exception {
        TestAdmin admin = newTenant("Revoke code");
        JsonNode created = body(admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of()))
                .andExpect(status().isCreated()));
        String id = created.get("id").asString();
        admin.session().perform(post("/api/v1/enrollment-codes/" + id + "/revoke")).andExpect(status().isNoContent());
        TestDevice device = new TestDevice("too-late");
        enroll(device, device.enrollBody(created.get("code").asString(), now())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_enrollment_code"));
        admin.session().perform(get("/api/v1/enrollment-codes")).andExpect(jsonPath("$[0].status").value("REVOKED"));
        // Revoking twice, or revoking a code that was used, is refused.
        admin.session().perform(post("/api/v1/enrollment-codes/" + id + "/revoke")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("code_not_active"));
        String usedCode = newCode(admin);
        TestDevice ok = new TestDevice("in-time");
        enroll(ok, ok.enrollBody(usedCode, now())).andExpect(status().isCreated());
        String usedId = owner.sql("SELECT id::text FROM enrollment_codes WHERE code_hash = :h")
                .param("h", EnrollmentCodes.hash(usedCode.replace("-", ""))).query(String.class).single();
        admin.session().perform(post("/api/v1/enrollment-codes/" + usedId + "/revoke"))
                .andExpect(status().isConflict());
        admin.session().perform(post("/api/v1/enrollment-codes/" + UUID.randomUUID() + "/revoke"))
                .andExpect(status().isNotFound());
        admin.session().perform(post("/api/v1/enrollment-codes/not-an-id/revoke"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void aCodeEnrollsOnlyIntoItsOwnTenant() throws Exception {
        TestAdmin a = newTenant("Bound A");
        TestAdmin b = newTenant("Bound B");
        TestDevice device = new TestDevice("bound");
        enroll(device, device.enrollBody(newCode(a), now())).andExpect(status().isCreated())
                .andExpect(jsonPath("$.tenantId").value(a.tenantId().toString()));
        assertThat(devicesOf(a)).hasSize(1);
        assertThat(devicesOf(b)).isEmpty();
    }

    @Test
    void theNormalizerAcceptsWhatPeopleTypeAndNothingElse() {
        String code = EnrollmentCodes.generate();
        assertThat(code).hasSize(12);
        assertThat(EnrollmentCodes.normalize(EnrollmentCodes.display(code))).isEqualTo(code);
        assertThat(EnrollmentCodes.normalize(" " + EnrollmentCodes.display(code).toLowerCase() + " ")).isEqualTo(code);
        assertThat(EnrollmentCodes.normalize(code.substring(1))).isNull();
        assertThat(EnrollmentCodes.normalize(code + "A")).isNull();
        assertThat(EnrollmentCodes.normalize("O0I1-L0O1-I1L0")).isNull(); // look-alikes are not in the alphabet
        assertThat(EnrollmentCodes.normalize(null)).isNull();
        assertThat(EnrollmentCodes.normalize("A".repeat(65))).isNull();
        // Codes do not repeat.
        assertThat(java.util.stream.Stream.generate(EnrollmentCodes::generate).limit(2000).distinct().count())
                .isEqualTo(2000);
    }

    private List<UUID> devicesOf(TestAdmin admin) {
        return owner.sql("SELECT id FROM devices WHERE tenant_id = :t").param("t", admin.tenantId())
                .query(UUID.class).list();
    }
}
