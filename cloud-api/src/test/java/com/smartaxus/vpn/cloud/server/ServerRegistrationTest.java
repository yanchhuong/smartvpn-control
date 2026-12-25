package com.smartaxus.vpn.cloud.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestServer;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Slice 2.1 (D-SVPN-022, D-SVPN-024): a Local Server registers with a one-time server code and a
 * signed proof, waits for a Cloud administrator's approval, and signs each later request with its
 * own token type. Server codes and device codes, and server tokens and device tokens, never work
 * in each other's place.
 */
class ServerRegistrationTest extends IntegrationTest {

    private static final String STATUS = "/api/server/v1/status";

    @Test
    void aServerCodeRegistersAPendingServerThatAnAdministratorApproves() throws Exception {
        TestAdmin admin = newTenant("Servers");
        JsonNode created = body(admin.session().perform(postJson("/api/v1/enrollment-codes",
                Map.of("label", "office server", "kind", "SERVER"))).andExpect(status().isCreated()));
        assertThat(created.get("kind").asString()).isEqualTo("SERVER");
        String code = created.get("code").asString();

        TestServer server = new TestServer("office-1");
        JsonNode answer = body(server.register(mvc, server.registerBody(code, now()))
                .andExpect(status().isCreated()));
        assertThat(answer.get("status").asString()).isEqualTo("PENDING");
        assertThat(answer.get("tenantId").asString()).isEqualTo(admin.tenantId().toString());
        assertThat(answer.get("identityKeyId").asString()).isEqualTo(server.keyId());
        assertThat(answer.properties().stream().map(Map.Entry::getKey).toList())
                .containsExactly("serverId", "tenantId", "status", "identityKeyId");
        server.serverId = UUID.fromString(answer.get("serverId").asString());

        // Stored: the public key and its ID, the tenant of the code. The code is now used.
        assertThat(owner.sql("SELECT tenant_id FROM servers WHERE id = :id").param("id", server.serverId)
                .query(UUID.class).single()).isEqualTo(admin.tenantId());
        assertThat(owner.sql("SELECT used_at IS NOT NULL FROM enrollment_codes WHERE id = :id")
                .param("id", UUID.fromString(created.get("id").asString())).query(Boolean.class).single()).isTrue();
        assertThat(audit(admin, "SERVER_REGISTRATION_REQUESTED", "SUCCESS")).containsExactly("SERVER");

        // Pending: it may ask where it stands, and nothing else.
        server.signedGet(mvc, STATUS, now()).andExpect(status().isOk())
                .andExpect(jsonPath("$.serverId").value(server.serverId.toString()))
                .andExpect(jsonPath("$.tenantId").value(admin.tenantId().toString()))
                .andExpect(jsonPath("$.name").value("office-1"))
                .andExpect(jsonPath("$.status").value("PENDING"));

        // The console lists it, approves it, and the server sees that at its next request.
        JsonNode listed = body(admin.session().perform(get("/api/v1/servers")).andExpect(status().isOk()));
        assertThat(listed.size()).isEqualTo(1);
        assertThat(listed.get(0).get("status").asString()).isEqualTo("PENDING");
        assertThat(listed.get(0).toString()).doesNotContain(server.identityPublicKey());
        admin.session().perform(post("/api/v1/servers/" + server.serverId + "/approve")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"))
                .andExpect(jsonPath("$.decidedBy").value(admin.userId().toString()));
        server.signedGet(mvc, STATUS, now()).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));
        assertThat(TestServer.view(admin, server.serverId).get("lastSeenAt").isNull()).isFalse();
        assertThat(audit(admin, "SERVER_APPROVED", "SUCCESS")).containsExactly("ADMIN");
    }

    @Test
    void aCodeOfOneKindNeverWorksForTheOtherAndStaysUnused() throws Exception {
        TestAdmin admin = newTenant("Code kinds");
        String deviceCode = newCode(admin);
        String serverCode = TestServer.newServerCode(admin);

        TestServer server = new TestServer("wrong-code-server");
        server.register(mvc, server.registerBody(deviceCode, now())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_enrollment_code"));
        TestDevice device = new TestDevice("wrong-code-device");
        enroll(device, device.enrollBody(serverCode, now())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_enrollment_code"));
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events
                        WHERE tenant_id = :t AND outcome = 'FAILURE'
                          AND action IN ('SERVER_REGISTRATION_REQUESTED', 'DEVICE_ENROLLMENT_REQUESTED')
                        ORDER BY seq""").param("t", admin.tenantId()).query(String.class).list())
                .containsExactly("code_wrong_kind", "code_wrong_kind");

        // Both codes are still unused, and each works for its own kind.
        server.register(mvc, server.registerBody(serverCode, now())).andExpect(status().isCreated());
        enroll(device, device.enrollBody(deviceCode, now())).andExpect(status().isCreated());

        // The list shows each code's kind; a kind that does not exist is refused.
        JsonNode codes = body(admin.session().perform(get("/api/v1/enrollment-codes")).andExpect(status().isOk()));
        assertThat(codes.valueStream().map(c -> c.get("kind").asString()).sorted().toList())
                .containsExactly("DEVICE", "SERVER");
        admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of("kind", "RELAY")))
                .andExpect(status().isBadRequest());
        // A code made without a kind is a device code, as before.
        assertThat(body(admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of()))
                .andExpect(status().isCreated())).get("kind").asString()).isEqualTo("DEVICE");
    }

    @Test
    void aBadRequestIsRefusedAndLeavesTheCodeUnused() throws Exception {
        TestAdmin admin = newTenant("Bad registrations");
        String code = TestServer.newServerCode(admin);
        TestServer server = new TestServer("careful-server");

        Map<String, Object> wrongProof = server.registerBody(code, now());
        wrongProof.put("proof", new TestServer("other").registerBody(code, now()).get("proof"));
        server.register(mvc, wrongProof).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_proof"));

        Map<String, Object> renamed = server.registerBody(code, now());
        renamed.put("serverName", "renamed-after-signing");
        server.register(mvc, renamed).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_proof"));

        server.register(mvc, server.registerBody(code, now().minus(Duration.ofMinutes(30))))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("timestamp_out_of_range"));

        Map<String, Object> badName = server.registerBody(code, now());
        badName.put("serverName", "bad\nname");
        server.register(mvc, badName).andExpect(status().isBadRequest());

        // No field for a private key, or for anything else.
        Map<String, Object> leaky = server.registerBody(code, now());
        leaky.put("privateKey", "cHJpdmF0ZQ==");
        server.register(mvc, leaky).andExpect(status().isBadRequest());
        Map<String, Object> tenantChosen = server.registerBody(code, now());
        tenantChosen.put("tenantId", UUID.randomUUID().toString());
        server.register(mvc, tenantChosen).andExpect(status().isBadRequest());

        assertThat(owner.sql("SELECT count(*) FROM servers WHERE tenant_id = :t").param("t", admin.tenantId())
                .query(Long.class).single()).isZero();
        server.register(mvc, server.registerBody(code, now())).andExpect(status().isCreated());
        // Used once: a second server cannot use it.
        TestServer second = new TestServer("second-use");
        second.register(mvc, second.registerBody(code, now())).andExpect(status().isForbidden());
        assertThat(audit(admin, "SERVER_REGISTRATION_REQUESTED", "FAILURE")).containsExactly("ANONYMOUS");
    }

    @Test
    void oneKeyIsOneIdentity() throws Exception {
        TestAdmin admin = newTenant("One key");
        TestServer first = TestServer.registered(mvc, admin, "first", now());

        TestServer copy = new TestServer("copied-key", first.identity);
        copy.register(mvc, copy.registerBody(TestServer.newServerCode(admin), now()))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("identity_key_in_use"));
        // A device's identity key cannot become a server's either.
        TestDevice device = enrolled(admin, "device-key");
        TestServer fromDevice = new TestServer("device-key-server", device.identity);
        fromDevice.register(mvc, fromDevice.registerBody(TestServer.newServerCode(admin), now()))
                .andExpect(status().isConflict());
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events
                        WHERE tenant_id = :t AND action = 'SERVER_REGISTRATION_REQUESTED' AND outcome = 'FAILURE'
                        ORDER BY seq""").param("t", admin.tenantId()).query(String.class).list())
                .containsExactly("identity_key_in_use", "identity_key_in_use");
    }

    @Test
    void serverAndDeviceTokensNeverWorkInEachOthersPlace() throws Exception {
        TestAdmin admin = newTenant("Token kinds");
        TestServer server = TestServer.approved(mvc, admin, "token-server", now());
        TestDevice device = approved(admin, "token-device");

        // A device token at the server API, and a server token at the device API.
        server.signedGet(mvc, STATUS, device.token("GET", STATUS, now())).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
        deviceGet(device, "/api/device/v1/status", server.token("GET", "/api/device/v1/status", now()))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_token"));
        // The server's own key, but the device token type, or the device audience.
        String deviceTyped = TestDevice.token(server.claims("GET", STATUS, now()).build(), server.identity,
                server.keyId(), "svpn-device+jwt", "EdDSA");
        server.signedGet(mvc, STATUS, deviceTyped).andExpect(status().isUnauthorized());
        server.signedGet(mvc, STATUS, server.token(server.claims("GET", STATUS, now())
                .audience(TestDevice.AUDIENCE).build())).andExpect(status().isUnauthorized());
        // Another path, another method, a forged signature, a token that lasts too long.
        server.signedGet(mvc, STATUS, server.token("GET", "/api/server/v1/other", now()))
                .andExpect(status().isUnauthorized());
        server.signedGet(mvc, STATUS, server.token("POST", STATUS, now())).andExpect(status().isUnauthorized());
        String forged = TestDevice.token(server.claims("GET", STATUS, now()).build(),
                TestDevice.newKeyPair("Ed25519"), server.keyId(), ServerTokenVerifier.TOKEN_TYPE, "EdDSA");
        server.signedGet(mvc, STATUS, forged).andExpect(status().isUnauthorized());
        server.signedGet(mvc, STATUS, server.token(server.claims("GET", STATUS, now())
                .expirationTime(Date.from(now().plus(Duration.ofHours(1)))).build()))
                .andExpect(status().isUnauthorized());
        // No token at all.
        mvc.perform(get(STATUS)).andExpect(status().isUnauthorized());

        // A token works once.
        String once = server.token("GET", STATUS, now());
        server.signedGet(mvc, STATUS, once).andExpect(status().isOk());
        server.signedGet(mvc, STATUS, once).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("token_replayed"));
        // An expired one says so, so the administrator can check the clock.
        JWTClaimsSet old = server.claims("GET", STATUS, now().minus(Duration.ofMinutes(10))).build();
        server.signedGet(mvc, STATUS, server.token(old)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("token_expired"));
        // Nothing else under /api/server is reachable, even with a valid token.
        server.signedGet(mvc, "/api/server/v1/config", now()).andExpect(status().isForbidden());
    }

    @Test
    void aRevokedOrRejectedServerIsRefusedAtOnce() throws Exception {
        TestAdmin admin = newTenant("Revocation");
        TestServer kept = TestServer.approved(mvc, admin, "revoked-server", now());
        admin.session().perform(post("/api/v1/servers/" + kept.serverId + "/revoke")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REVOKED"));
        kept.signedGet(mvc, STATUS, now()).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("server_revoked"));

        TestServer refused = TestServer.registered(mvc, admin, "rejected-server", now());
        admin.session().perform(post("/api/v1/servers/" + refused.serverId + "/reject")).andExpect(status().isOk());
        refused.signedGet(mvc, STATUS, now()).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("server_rejected"));

        // There is no way back, and only a pending server can be decided.
        admin.session().perform(post("/api/v1/servers/" + kept.serverId + "/approve"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("server_not_pending"));
        admin.session().perform(post("/api/v1/servers/" + refused.serverId + "/revoke"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("server_not_approved"));
        assertThat(audit(admin, "SERVER_REVOKED", "SUCCESS")).containsExactly("ADMIN");
        assertThat(audit(admin, "SERVER_REJECTED", "SUCCESS")).containsExactly("ADMIN");
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events WHERE tenant_id = :t AND outcome = 'FAILURE'
                          AND action IN ('SERVER_APPROVED', 'SERVER_REVOKED') ORDER BY seq""")
                .param("t", admin.tenantId()).query(String.class).list())
                .containsExactly("server_not_pending", "server_not_approved");
    }

    @Test
    void aSuspendedTenantsServerIsRefused() throws Exception {
        TestAdmin admin = newTenant("Suspended servers");
        TestServer server = TestServer.approved(mvc, admin, "suspended-server", now());
        String code = TestServer.newServerCode(admin);
        owner.sql("UPDATE tenants SET status = 'SUSPENDED' WHERE id = :t").param("t", admin.tenantId()).update();
        server.signedGet(mvc, STATUS, now()).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("tenant_suspended"));
        TestServer late = new TestServer("late-server");
        late.register(mvc, late.registerBody(code, now())).andExpect(status().isForbidden());
    }

    @Test
    void readOnlyRolesSeeServersButDecideNothing() throws Exception {
        TestAdmin admin = newTenant("Server roles");
        TestServer pending = TestServer.registered(mvc, admin, "role-pending", now());
        TestServer approved = TestServer.approved(mvc, admin, "role-approved", now());
        for (String role : List.of("VIEWER", "AUDITOR")) {
            TestAdmin user = newUser(admin, role);
            user.session().perform(get("/api/v1/servers")).andExpect(status().isOk());
            user.session().perform(get("/api/v1/servers/" + pending.serverId)).andExpect(status().isOk());
            for (String path : List.of("/api/v1/servers/" + pending.serverId + "/approve",
                    "/api/v1/servers/" + pending.serverId + "/reject",
                    "/api/v1/servers/" + approved.serverId + "/revoke")) {
                user.session().perform(post(path)).andExpect(status().isForbidden());
            }
        }
        TestAdmin administrator = newUser(admin, "ADMIN");
        administrator.session().perform(post("/api/v1/servers/" + pending.serverId + "/approve"))
                .andExpect(status().isOk());
        assertThat(TestServer.view(admin, approved.serverId).get("status").asString()).isEqualTo("APPROVED");
    }

    /** The actor type of each audit line of {@code action} with {@code outcome} in the tenant. */
    private List<String> audit(TestAdmin admin, String action, String outcome) {
        return owner.sql("""
                        SELECT actor_type FROM audit_events
                        WHERE tenant_id = :t AND action = :action AND outcome = :outcome
                        ORDER BY seq""")
                .param("t", admin.tenantId()).param("action", action).param("outcome", outcome)
                .query(String.class).list();
    }
}
