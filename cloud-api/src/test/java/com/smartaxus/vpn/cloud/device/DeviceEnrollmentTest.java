package com.smartaxus.vpn.cloud.device;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.signing.KeySet;
import com.smartaxus.vpn.cloud.signing.SigningKeys;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * S3-02 and S3-03: a device enrolls with a code, its public keys and a proof that it holds the
 * identity private key. No private key can be sent; bad codes are refused, audited and rate-limited.
 */
class DeviceEnrollmentTest extends IntegrationTest {

    @Test
    void aDeviceEnrollsWithPublicKeysAndAProofAndIsPending() throws Exception {
        TestAdmin admin = newTenant("Enroll");
        TestDevice device = new TestDevice("Reception PC 1");
        JsonNode answer = body(enroll(device, device.enrollBody(newCode(admin), now()))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.tenantId").value(admin.tenantId().toString()))
                .andExpect(jsonPath("$.identityKeyId").value(device.keyId())));
        // The answer carries no credential: the device already holds its keys.
        assertThat(answer.propertyNames()).containsExactlyInAnyOrder("deviceId", "tenantId", "status",
                "identityKeyId", "keySet");
        // D-SVPN-019 point 4: the key set comes at enrollment too. It is the one every configuration carries,
        // signed by the root, and it lists public keys only.
        String keySet = answer.get("keySet").asString();
        assertThat(keySet).isEqualTo(Files.readString(TestSigning.get().keySetFile(), StandardCharsets.US_ASCII)
                .strip());
        KeySet verified = KeySet.verify(keySet, SigningKeys.raw(TestSigning.get().root().getPublic()));
        assertThat(verified.keys()).extracting(KeySet.Key::purpose).contains(KeySet.PURPOSE_DEVICE_CONFIG);
        assertThat(keySet).doesNotContain("PRIVATE");

        UUID id = UUID.fromString(answer.get("deviceId").asString());
        admin.session().perform(get("/api/v1/devices/" + id)).andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Reception PC 1"))
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.wireguardPublicKey").value(device.wireguardPublicKey()))
                .andExpect(jsonPath("$.identityKeyId").value(device.keyId()))
                .andExpect(jsonPath("$.decidedAt").doesNotExist());
        admin.session().perform(get("/api/v1/devices").param("status", "PENDING")).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(id.toString()));
        admin.session().perform(get("/api/v1/devices").param("status", "APPROVED")).andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
    }

    @Test
    void theRequestHasNoFieldForAPrivateKeyAndUnknownFieldsAreRefused() throws Exception {
        // The request type itself: six fields, none of them private.
        List<String> fields = Arrays.stream(DeviceApiController.EnrollRequest.class.getRecordComponents())
                .map(RecordComponent::getName).toList();
        assertThat(fields).containsExactly("code", "deviceName", "identityPublicKey", "wireguardPublicKey",
                "timestamp", "proof");

        TestAdmin admin = newTenant("Strict enroll");
        String code = newCode(admin);
        TestDevice device = new TestDevice("leaky");
        for (String extra : List.of("privateKey", "wireguardPrivateKey", "identityPrivateKey", "presharedKey",
                "tenantId", "status")) {
            Map<String, Object> body = device.enrollBody(code, now());
            body.put(extra, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
            enroll(device, body).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("bad_request"));
        }
        // Nothing was stored, and the code is still good: the refused requests never reached it.
        assertThat(owner.sql("SELECT count(*) FROM devices WHERE tenant_id = :t").param("t", admin.tenantId())
                .query(Long.class).single()).isZero();
        enroll(device, device.enrollBody(code, now())).andExpect(status().isCreated());
    }

    @Test
    void theProofMustComeFromTheIdentityKeyAndCoverEveryField() throws Exception {
        TestAdmin admin = newTenant("Proof");
        String code = newCode(admin);
        TestDevice device = new TestDevice("prover");
        TestDevice other = new TestDevice("someone-else");

        // Signed by another key.
        Map<String, Object> body = device.enrollBody(code, now());
        body.put("proof", other.enrollBody(code, now()).get("proof"));
        enroll(device, body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_proof"));

        // Any field changed after signing: the WireGuard key, the name, the time, the identity key.
        body = device.enrollBody(code, now());
        body.put("wireguardPublicKey", other.wireguardPublicKey());
        enroll(device, body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_proof"));
        body = device.enrollBody(code, now());
        body.put("deviceName", "renamed");
        enroll(device, body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_proof"));
        body = device.enrollBody(code, now());
        body.put("timestamp", now().plusSeconds(1).toString());
        enroll(device, body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_proof"));
        body = device.enrollBody(code, now());
        body.put("identityPublicKey", other.identityPublicKey());
        enroll(device, body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_proof"));

        // A proof made for another code does not work with this one.
        body = device.enrollBody(newCode(admin), now());
        body.put("code", code);
        enroll(device, body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_proof"));

        // None of that used up the code.
        enroll(device, device.enrollBody(code, now())).andExpect(status().isCreated());
    }

    @Test
    void malformedAndStaleRequestsAreRefused() throws Exception {
        TestAdmin admin = newTenant("Malformed");
        String code = newCode(admin);
        // Each case comes from its own device and address, so the rate limit does not interfere.
        Map<String, java.util.function.Function<TestDevice, String>> changes = new java.util.LinkedHashMap<>();
        changes.put("identityPublicKey", d -> "not base64");
        changes.put("identityPublicKey ", d -> "AAAA"); // too short
        changes.put("identityPublicKey  ", d -> "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); // all zero
        changes.put("wireguardPublicKey", TestDevice::identityPublicKey); // the same key twice
        changes.put("wireguardPublicKey ", d -> d.wireguardPublicKey().substring(0, 42) + "=="); // not 32 bytes
        changes.put("deviceName", d -> "");
        changes.put("deviceName ", d -> "two\nlines");
        changes.put("deviceName  ", d -> "x".repeat(64));
        changes.put("timestamp", d -> "yesterday");
        changes.put("proof", d -> "AAAA");
        for (var change : changes.entrySet()) {
            TestDevice device = new TestDevice("careless");
            Map<String, Object> body = device.enrollBody(code, now());
            body.put(change.getKey().strip(), change.getValue().apply(device));
            enroll(device, body).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("bad_request"));
        }
        TestDevice forgetful = new TestDevice("forgetful");
        Map<String, Object> missing = forgetful.enrollBody(code, now());
        missing.remove("proof");
        enroll(forgetful, missing).andExpect(status().isBadRequest());

        // A correctly signed request whose time is too far off: an old capture, or a wrong clock.
        TestDevice late = new TestDevice("late");
        enroll(late, late.enrollBody(code, now().minus(Duration.ofMinutes(11)))).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("timestamp_out_of_range"));
        enroll(late, late.enrollBody(code, now().plus(Duration.ofMinutes(11)))).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("timestamp_out_of_range"));
        enroll(late, late.enrollBody(code, now().minus(Duration.ofMinutes(9)))).andExpect(status().isCreated());
    }

    @Test
    void usedExpiredRevokedAndUnknownCodesGetOneAnswerAndAreAudited() throws Exception {
        TestAdmin admin = newTenant("Bad codes");

        String used = newCode(admin);
        TestDevice first = new TestDevice("first");
        enroll(first, first.enrollBody(used, now())).andExpect(status().isCreated());

        JsonNode toRevoke = body(admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of())));
        admin.session().perform(post("/api/v1/enrollment-codes/" + toRevoke.get("id").asString() + "/revoke"))
                .andExpect(status().isNoContent());

        String expired = newCode(admin);
        clock.advance(Duration.ofMinutes(16));

        String unknown = "ABCD-EFGH-JKMN";
        String[] answers = new String[4];
        int i = 0;
        for (String code : List.of(used, toRevoke.get("code").asString(), expired, unknown)) {
            TestDevice device = new TestDevice("refused-" + i);
            answers[i++] = enroll(device, device.enrollBody(code, now())).andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("invalid_enrollment_code"))
                    .andReturn().getResponse().getContentAsString();
        }
        // The caller cannot tell the four cases apart.
        assertThat(answers).containsOnly(answers[0]);

        // The audit log can: each attempt is recorded with its reason, in the code's tenant.
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events
                        WHERE tenant_id = :t AND action = 'DEVICE_ENROLLMENT_REQUESTED' AND outcome = 'FAILURE'
                        ORDER BY seq""")
                .param("t", admin.tenantId()).query(String.class).list())
                .containsExactly("code_used", "code_revoked", "code_expired");
        // An unknown code belongs to no tenant.
        assertThat(owner.sql("""
                        SELECT count(*) FROM audit_events
                        WHERE tenant_id IS NULL AND action = 'DEVICE_ENROLLMENT_REQUESTED' AND reason = 'code_unknown'""")
                .query(Long.class).single()).isPositive();
        assertThat(owner.sql("SELECT count(*) FROM devices WHERE tenant_id = :t").param("t", admin.tenantId())
                .query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void aSuspendedTenantsCodesDoNotEnroll() throws Exception {
        TestAdmin admin = newTenant("Suspended enroll");
        String code = newCode(admin);
        owner.sql("UPDATE tenants SET status = 'SUSPENDED' WHERE id = :t").param("t", admin.tenantId()).update();
        TestDevice device = new TestDevice("orphan");
        enroll(device, device.enrollBody(code, now())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_enrollment_code"));
        assertThat(owner.sql("SELECT reason FROM audit_events WHERE tenant_id = :t AND outcome = 'FAILURE'")
                .param("t", admin.tenantId()).query(String.class).list()).containsExactly("tenant_suspended");
    }

    @Test
    void aKeyAlreadyRegisteredIsRefusedAndTheCodeStaysUsable() throws Exception {
        TestAdmin admin = newTenant("Duplicate keys");
        TestDevice device = enrolled(admin, "original");

        // The same device identity again, with a new code.
        String code = newCode(admin);
        enroll(device, device.enrollBody(code, now())).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("device_already_enrolled"));

        // Another identity that claims the first device's WireGuard key.
        TestDevice copycat = new TestDevice("copycat");
        Map<String, Object> body = copycat.enrollBody(code, now());
        body.put("wireguardPublicKey", device.wireguardPublicKey());
        body.put("proof", TestDevice.sign(DeviceEnrollmentService.proofMessage(code.replace("-", ""),
                copycat.identityPublicKey(), device.wireguardPublicKey(), copycat.name,
                (String) body.get("timestamp")), copycat.identity));
        enroll(copycat, body).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("wireguard_key_in_use"));

        // Both refusals left the code unused.
        enroll(copycat, copycat.enrollBody(code, now())).andExpect(status().isCreated());
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events
                        WHERE tenant_id = :t AND action = 'DEVICE_ENROLLMENT_REQUESTED' AND outcome = 'FAILURE'
                        ORDER BY seq""")
                .param("t", admin.tenantId()).query(String.class).list())
                .containsExactly("identity_key_in_use", "wireguard_key_in_use");
    }

    @Test
    void failedEnrollmentsAreLimitedPerAddress() throws Exception {
        clock.advance(Duration.ofMinutes(10)); // a fresh window
        TestAdmin admin = newTenant("Enroll limit");
        TestDevice guesser = new TestDevice("guesser");
        for (int i = 0; i < 10; i++) {
            enroll(guesser, guesser.enrollBody("ABCD-EFGH-JK" + "23456789AB".charAt(i) + "N", now()))
                    .andExpect(status().isForbidden());
        }
        // From now on even a valid code is refused from that address, with a hint when to retry.
        String good = newCode(admin);
        enroll(guesser, guesser.enrollBody(good, now())).andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After")).andExpect(jsonPath("$.error").value("rate_limited"));
        // Another address is not affected, and the code was not used up by the refused request.
        TestDevice honest = new TestDevice("honest");
        enroll(honest, honest.enrollBody(good, now())).andExpect(status().isCreated());
        // After the window the first address may try again.
        clock.advance(Duration.ofMinutes(10));
        enroll(guesser, guesser.enrollBody(newCode(admin), now())).andExpect(status().isCreated());
    }

    @Test
    void theEnrollmentEndpointRefusesOversizedBodiesAndOtherMethods() throws Exception {
        TestDevice device = new TestDevice("big");
        Map<String, Object> body = device.enrollBody("ABCD-EFGH-JKMN", now());
        body.put("deviceName", "x".repeat(20_000));
        enroll(device, body).andExpect(status().isContentTooLarge());
        mvc.perform(get("/api/device/v1/enroll")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/device/v1/anything-else")).andExpect(status().isUnauthorized());
    }
}
