package com.smartaxus.vpn.cloud.device;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import tools.jackson.databind.JsonNode;

/**
 * S3-04 and S3-05: a new device is pending and gets nothing until an administrator approves it; a
 * rejected or revoked device's requests are refused, and a revoked device is in no peer list. Also:
 * how a device signs its requests, and everything about such a signature that is refused.
 */
class DeviceLifecycleTest extends IntegrationTest {

    private static final String STATUS = "/api/device/v1/status";
    private static final String CONFIG = "/api/device/v1/config";

    @Test
    void aPendingDeviceGetsNoConfigurationUntilItIsApproved() throws Exception {
        TestAdmin admin = newTenant("Pending");
        TestDevice device = enrolled(admin, "waiting");

        // It may ask how its enrollment stands, and nothing else.
        deviceGet(device, STATUS).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.deviceId").value(device.deviceId.toString()));
        deviceGet(device, CONFIG).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("device_not_approved"))
                .andExpect(jsonPath("$.config").doesNotExist()).andExpect(jsonPath("$.keySet").doesNotExist());

        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"))
                .andExpect(jsonPath("$.decidedBy").value(admin.userId().toString()));

        deviceGet(device, STATUS).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("APPROVED"));
        JsonNode config = config(device);   // signed, and checked as the device checks it
        assertThat(config.get("deviceId").asString()).isEqualTo(device.deviceId.toString());
        assertThat(config.get("tenantId").asString()).isEqualTo(admin.tenantId().toString());
        assertThat(config.get("roles").size()).isEqualTo(1);
        assertThat(config.get("roles").get(0).asString()).isEqualTo("client");   // never connector or relay by default
        assertThat(config.get("peers").isEmpty()).isTrue();                    // no connection, no peers

        // A decision is made once.
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("device_not_pending"));
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/reject"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("device_not_pending"));
    }

    @Test
    void aRejectedDeviceIsRefusedForGood() throws Exception {
        TestAdmin admin = newTenant("Rejected");
        TestDevice device = enrolled(admin, "unwanted");
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/reject")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED"));

        deviceGet(device, STATUS).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_rejected"));
        deviceGet(device, CONFIG).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_rejected"));

        // There is no way back: not approve, not revoke.
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve"))
                .andExpect(status().isConflict());
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/revoke"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("device_not_approved"));
        // And the same identity cannot simply enroll again.
        enroll(device, device.enrollBody(newCode(admin), now())).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("device_already_enrolled"));
    }

    @Test
    void aRevokedDeviceIsRefusedAndDisappearsFromItsPeersConfiguration() throws Exception {
        TestAdmin admin = newTenant("Revoked");
        TestDevice laptop = approved(admin, "laptop");
        TestDevice server = approved(admin, "server");
        TestDevice printer = approved(admin, "printer");
        connect(admin, laptop, server);
        connect(admin, printer, server);

        assertThat(config(server).get("peers").size()).isEqualTo(2);
        JsonNode laptopPeers = config(laptop).get("peers");
        assertThat(laptopPeers.size()).isEqualTo(1);
        assertThat(laptopPeers.get(0).get("deviceId").asString()).isEqualTo(server.deviceId.toString());
        assertThat(laptopPeers.get(0).get("name").asString()).isEqualTo("server");
        assertThat(laptopPeers.get(0).get("wireguardPublicKey").asString()).isEqualTo(server.wireguardPublicKey());

        // A pending device cannot be revoked (it is rejected instead).
        TestDevice pending = enrolled(admin, "pending");
        admin.session().perform(post("/api/v1/devices/" + pending.deviceId + "/revoke"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("device_not_approved"));

        admin.session().perform(post("/api/v1/devices/" + laptop.deviceId + "/revoke")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REVOKED"))
                .andExpect(jsonPath("$.revokedBy").value(admin.userId().toString()));

        // Its very next requests are refused.
        deviceGet(laptop, CONFIG).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_revoked"));
        deviceGet(laptop, STATUS).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_revoked"));

        // It is gone from the server's peers; the printer is still there.
        JsonNode serverConfig = config(server);
        assertThat(serverConfig.get("peers").size()).isEqualTo(1);
        assertThat(serverConfig.get("peers").get(0).get("deviceId").asString()).isEqualTo(printer.deviceId.toString());
        assertThat(serverConfig.toString()).doesNotContain(laptop.deviceId.toString())
                .doesNotContain(laptop.wireguardPublicKey());

        // Its connection was removed, and no new one can be made with it.
        admin.session().perform(get("/api/v1/connections")).andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.status == 'ACTIVE')]", hasSize(1)))
                .andExpect(jsonPath("$[?(@.status == 'REMOVED')]", hasSize(1)));
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", laptop.deviceId.toString(),
                "deviceBId", printer.deviceId.toString()))).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("device_not_approved"));

        // No way back.
        admin.session().perform(post("/api/v1/devices/" + laptop.deviceId + "/approve"))
                .andExpect(status().isConflict());
        admin.session().perform(post("/api/v1/devices/" + laptop.deviceId + "/revoke"))
                .andExpect(status().isConflict());

        // Even if a connection row to a revoked device existed, the peer list would leave it out.
        owner.sql("""
                        INSERT INTO connections (tenant_id, device_a_id, device_b_id, created_by, created_at)
                        VALUES (:t, LEAST(:a, :b), GREATEST(:a, :b), :by, now())""")
                .param("t", admin.tenantId()).param("a", laptop.deviceId).param("b", server.deviceId)
                .param("by", admin.userId()).update();
        assertThat(config(server).get("peers").size()).isEqualTo(1);
    }

    @Test
    void aSuspendedTenantsDevicesAreRefused() throws Exception {
        TestAdmin admin = newTenant("Suspended devices");
        TestDevice device = approved(admin, "stranded");
        deviceGet(device, CONFIG).andExpect(status().isOk());
        owner.sql("UPDATE tenants SET status = 'SUSPENDED' WHERE id = :t").param("t", admin.tenantId()).update();
        deviceGet(device, CONFIG).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("tenant_suspended"));
    }

    @Test
    void aSignedRequestWorksOnceAndOnlyForItsOwnMethodAndPath() throws Exception {
        TestAdmin admin = newTenant("Tokens");
        TestDevice device = approved(admin, "signer");

        String token = device.token("GET", CONFIG, now());
        deviceGet(device, CONFIG, token).andExpect(status().isOk());
        // A captured request cannot be sent again.
        deviceGet(device, CONFIG, token).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("token_replayed"));
        // A token for one path does not open another, and one for another method does not either.
        deviceGet(device, CONFIG, device.token("GET", STATUS, now())).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(device, CONFIG, device.token("POST", CONFIG, now())).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));

        // No token, or something that is not one.
        mvc.perform(get(CONFIG)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("unauthorized"));
        mvc.perform(get(CONFIG).header(HttpHeaders.AUTHORIZATION, "Basic dXNlcjpwYXNz"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(device, CONFIG, "not.a.token").andExpect(status().isUnauthorized());
        deviceGet(device, CONFIG, "x".repeat(3000)).andExpect(status().isUnauthorized());

        // The device was seen.
        assertThat(owner.sql("SELECT last_seen_at IS NOT NULL FROM devices WHERE id = :id")
                .param("id", device.deviceId).query(Boolean.class).single()).isTrue();
    }

    @Test
    void tokensWithWrongTimesAudienceTypeOrAlgorithmAreRefused() throws Exception {
        TestAdmin admin = newTenant("Token claims");
        TestDevice device = approved(admin, "strict");

        // Expired (beyond the allowed clock difference of two minutes).
        JWTClaimsSet expired = device.claims("GET", CONFIG, now().minus(Duration.ofMinutes(5))).build();
        deviceGet(device, CONFIG, device.token(expired)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("token_expired"));
        // Issued in the future.
        JWTClaimsSet future = device.claims("GET", CONFIG, now().plus(Duration.ofMinutes(5))).build();
        deviceGet(device, CONFIG, device.token(future)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        // Valid for too long.
        JWTClaimsSet longLived = device.claims("GET", CONFIG, now())
                .expirationTime(Date.from(now().plus(Duration.ofHours(1)))).build();
        deviceGet(device, CONFIG, device.token(longLived)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        // No expiry, no ID, an over-long ID.
        deviceGet(device, CONFIG, device.token(device.claims("GET", CONFIG, now()).expirationTime(null).build()))
                .andExpect(status().isUnauthorized());
        deviceGet(device, CONFIG, device.token(device.claims("GET", CONFIG, now()).jwtID(null).build()))
                .andExpect(status().isUnauthorized());
        deviceGet(device, CONFIG, device.token(device.claims("GET", CONFIG, now()).jwtID("j".repeat(65)).build()))
                .andExpect(status().isUnauthorized());
        // Made for another service, or for another subject.
        deviceGet(device, CONFIG, device.token(device.claims("GET", CONFIG, now()).audience("another-api").build()))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(device, CONFIG, device.token(device.claims("GET", CONFIG, now()).subject("someone").build()))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_token"));

        // Another token type, no type, another algorithm name.
        JWTClaimsSet good = device.claims("GET", CONFIG, now()).build();
        deviceGet(device, CONFIG, TestDevice.token(good, device.identity, device.keyId(), "JWT", "EdDSA"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(device, CONFIG, TestDevice.token(good, device.identity, device.keyId(), null, "EdDSA"))
                .andExpect(status().isUnauthorized());
        deviceGet(device, CONFIG, TestDevice.token(good, device.identity, device.keyId(),
                DeviceTokenVerifier.TOKEN_TYPE, "HS256")).andExpect(status().isUnauthorized());
        // "alg": "none", with and without a signature (built by hand: the library refuses to make one).
        String noneHeader = Base64.getUrlEncoder().withoutPadding().encodeToString(("{\"alg\":\"none\",\"typ\":\""
                + DeviceTokenVerifier.TOKEN_TYPE + "\",\"kid\":\"" + device.keyId() + "\"}")
                .getBytes(StandardCharsets.UTF_8));
        String nonePayload = good.toPayload().toBase64URL().toString();
        deviceGet(device, CONFIG, noneHeader + "." + nonePayload + ".").andExpect(status().isUnauthorized());
        deviceGet(device, CONFIG, noneHeader + "." + nonePayload + "." + TestDevice.sign(noneHeader + "."
                + nonePayload, device.identity)).andExpect(status().isUnauthorized());
        // An unsigned token.
        String unsigned = TestDevice.token(good, device.identity, device.keyId(), DeviceTokenVerifier.TOKEN_TYPE,
                "EdDSA");
        deviceGet(device, CONFIG, unsigned.substring(0, unsigned.lastIndexOf('.') + 1))
                .andExpect(status().isUnauthorized());

        // None of the refused tokens was remembered as used: the good one still works.
        deviceGet(device, CONFIG, device.token(good)).andExpect(status().isOk());
    }

    @Test
    void aDeviceCannotSignAsAnotherDevice() throws Exception {
        TestAdmin admin = newTenant("Impersonation");
        TestDevice victim = approved(admin, "victim");
        TestDevice attacker = approved(admin, "attacker");
        KeyPair stranger = TestDevice.newKeyPair("Ed25519");

        // The victim's key ID, signed with the attacker's (enrolled) key or with an unknown key.
        JWTClaimsSet asVictim = victim.claims("GET", CONFIG, now()).build();
        deviceGet(attacker, CONFIG, TestDevice.token(asVictim, attacker.identity, victim.keyId(),
                DeviceTokenVerifier.TOKEN_TYPE, "EdDSA")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(attacker, CONFIG, TestDevice.token(asVictim, stranger, victim.keyId(),
                DeviceTokenVerifier.TOKEN_TYPE, "EdDSA")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        // The attacker's own key ID with the victim as subject.
        deviceGet(attacker, CONFIG, TestDevice.token(asVictim, attacker.identity, attacker.keyId(),
                DeviceTokenVerifier.TOKEN_TYPE, "EdDSA")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        // A key ID nobody enrolled.
        TestDevice ghost = new TestDevice("ghost");
        deviceGet(ghost, CONFIG).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));

        // A revoked device learns it is revoked only with its own valid signature; a forger learns nothing.
        admin.session().perform(post("/api/v1/devices/" + victim.deviceId + "/revoke")).andExpect(status().isOk());
        deviceGet(attacker, CONFIG, TestDevice.token(victim.claims("GET", CONFIG, now()).build(), stranger,
                victim.keyId(), DeviceTokenVerifier.TOKEN_TYPE, "EdDSA")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(victim, CONFIG).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_revoked"));
    }

    @Test
    void connectionsAreDenyByDefaultAndOnlyBetweenApprovedDevices() throws Exception {
        TestAdmin admin = newTenant("Connections");
        TestDevice one = approved(admin, "one");
        TestDevice two = approved(admin, "two");
        TestDevice pending = enrolled(admin, "pending");

        // Approved, but not connected: no peers.
        assertThat(config(one).get("peers").isEmpty()).isTrue();
        assertThat(config(two).get("peers").isEmpty()).isTrue();

        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", one.deviceId.toString(),
                "deviceBId", pending.deviceId.toString()))).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("device_not_approved"));
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", one.deviceId.toString(),
                "deviceBId", one.deviceId.toString()))).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("same_device"));
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", one.deviceId.toString(),
                "deviceBId", UUID.randomUUID().toString()))).andExpect(status().isNotFound());
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", one.deviceId.toString())))
                .andExpect(status().isBadRequest());

        String id = connect(admin, one, two);
        // The same pair again, in either order, is refused.
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", two.deviceId.toString(),
                "deviceBId", one.deviceId.toString()))).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("connection_exists"));

        assertThat(config(one).get("peers").get(0).get("deviceId").asString()).isEqualTo(two.deviceId.toString());
        assertThat(config(two).get("peers").get(0).get("deviceId").asString()).isEqualTo(one.deviceId.toString());

        admin.session().perform(post("/api/v1/connections/" + id + "/remove")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REMOVED"));
        admin.session().perform(post("/api/v1/connections/" + id + "/remove")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("connection_not_active"));
        admin.session().perform(post("/api/v1/connections/" + UUID.randomUUID() + "/remove"))
                .andExpect(status().isNotFound());
        assertThat(config(one).get("peers").isEmpty()).isTrue();
        assertThat(config(two).get("peers").isEmpty()).isTrue();

        // After removal the pair can be connected again.
        connect(admin, two, one);
        assertThat(config(one).get("peers").size()).isEqualTo(1);
    }

    private String connect(TestAdmin admin, TestDevice a, TestDevice b) throws Exception {
        return body(admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId",
                a.deviceId.toString(), "deviceBId", b.deviceId.toString()))).andExpect(status().isCreated()))
                .get("id").asString();
    }
}
