package com.smartaxus.vpn.cloud.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.support.ConsoleSession;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import tools.jackson.databind.JsonNode;

/**
 * D-SVPN-020: a tenant's owners manage its console users, each role can do exactly what it should,
 * nobody changes their own account here, and a tenant always keeps an enabled owner.
 */
class ConsoleUserTest extends IntegrationTest {

    private static final String USERS = "/api/v1/console-users";

    @Autowired
    private ConsoleUserService service;

    @Test
    void anOwnerAddsAUserWhoMustFinishSetup() throws Exception {
        TestAdmin ownerUser = newTenant("Add user");
        String email = uniqueEmail("New.Auditor");
        // A second after the owner, so the list's "oldest first" order is the order they were added in.
        // Two rows made at the same instant are ordered by their random IDs.
        clock.advance(Duration.ofSeconds(1));
        JsonNode created = body(ownerUser.session().perform(postJson(USERS, Map.of("email", "  " + email.toUpperCase(),
                        "role", "AUDITOR")))
                .andExpect(status().isCreated())
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store"))));
        JsonNode user = created.get("user");
        String temporary = created.get("temporaryPassword").asString();
        assertThat(temporary).hasSize(20);
        assertThat(user.get("email").asString()).isEqualTo(email.toLowerCase());
        assertThat(user.get("role").asString()).isEqualTo("AUDITOR");
        assertThat(user.get("enabled").asBoolean()).isTrue();
        assertThat(user.get("mfaEnabled").asBoolean()).isFalse();
        assertThat(user.get("mustChangePassword").asBoolean()).isTrue();
        assertThat(user.get("createdBy").asString()).isEqualTo(ownerUser.userId().toString());
        UUID id = UUID.fromString(user.get("id").asString());

        // In the owner's tenant, stored only as a hash.
        assertThat(owner.sql("SELECT tenant_id FROM admin_users WHERE id = :id").param("id", id).query(UUID.class)
                .single()).isEqualTo(ownerUser.tenantId());
        assertThat(owner.sql("SELECT password_hash FROM admin_users WHERE id = :id").param("id", id)
                .query(String.class).single()).startsWith("{bcrypt}").doesNotContain(temporary);

        // The list shows both users, oldest first, and nothing secret.
        JsonNode list = body(ownerUser.session().perform(get(USERS)).andExpect(status().isOk()));
        assertThat(list.size()).isEqualTo(2);
        assertThat(list.get(0).get("id").asString()).isEqualTo(ownerUser.userId().toString());
        assertThat(list.get(1).get("id").asString()).isEqualTo(id.toString());
        Set<String> fields = new TreeSet<>(list.get(1).propertyNames());
        assertThat(fields).containsExactlyInAnyOrder("id", "email", "role", "enabled", "mfaEnabled",
                "mustChangePassword", "createdAt", "createdBy");
        assertThat(list.get(0).get("createdBy").isNull()).as("made by the operator command").isTrue();

        // The temporary password opens only the setup.
        ConsoleSession first = browser();
        first.perform(postJson("/api/v1/auth/login", Map.of("email", email, "password", temporary)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("AUDITOR"))
                .andExpect(jsonPath("$.mustChangePassword").value(true));
        first.perform(get("/api/v1/devices")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));
        TestAdmin auditor = finishSetup(ownerUser.tenantId(), id, email.toLowerCase(), temporary);
        auditor.session().perform(get("/api/v1/audit-events")).andExpect(status().isOk());

        // Audited, with the role given.
        JsonNode event = latest(ownerUser, "CONSOLE_USER_CREATED");
        assertThat(event.get("outcome").asString()).isEqualTo("SUCCESS");
        assertThat(event.get("actorId").asString()).isEqualTo(ownerUser.userId().toString());
        assertThat(event.get("targetId").asString()).isEqualTo(id.toString());
        assertThat(event.get("details").get("role").asString()).isEqualTo("AUDITOR");
    }

    @Test
    void anEmailInUseOrBadInputCreatesNothing() throws Exception {
        TestAdmin ownerUser = newTenant("Bad input");
        TestAdmin elsewhere = newTenant("Elsewhere");
        long before = owner.sql("SELECT count(*) FROM admin_users").query(Long.class).single();

        // An email used in another tenant: refused without saying where.
        String answer = ownerUser.session().perform(postJson(USERS, Map.of("email", elsewhere.email(), "role",
                "VIEWER"))).andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("email_unavailable"))
                .andReturn().getResponse().getContentAsString();
        assertThat(answer).doesNotContain(elsewhere.tenantId().toString()).doesNotContain("Elsewhere")
                .doesNotContain("temporaryPassword");
        ownerUser.session().perform(postJson(USERS, Map.of("email", "not an email", "role", "VIEWER")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("validation_failed"));
        ownerUser.session().perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "ROOT")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("validation_failed"));
        ownerUser.session().perform(postJson(USERS, Map.of("email", uniqueEmail("x"))))
                .andExpect(status().isBadRequest());
        // Nothing a request could use to skip the setup or pick a tenant is accepted.
        ownerUser.session().perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "VIEWER",
                "mustChangePassword", false))).andExpect(status().isBadRequest());
        ownerUser.session().perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "VIEWER",
                "tenantId", elsewhere.tenantId().toString()))).andExpect(status().isBadRequest());
        ownerUser.session().perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "VIEWER",
                "password", "chosen-by-the-owner-1"))).andExpect(status().isBadRequest());

        assertThat(owner.sql("SELECT count(*) FROM admin_users").query(Long.class).single()).isEqualTo(before);
        assertThat(latest(ownerUser, "CONSOLE_USER_CREATED").get("reason").asString()).isEqualTo("email_unavailable");
    }

    @Test
    void eachRoleCanDoExactlyWhatItShould() throws Exception {
        TestAdmin ownerUser = newTenant("Roles");
        TestAdmin admin = added(ownerUser, "ADMIN");
        TestAdmin auditor = added(ownerUser, "AUDITOR");
        TestAdmin viewer = added(ownerUser, "VIEWER");
        TestDevice pending = enrolled(ownerUser, "roles-pending");
        String target = viewer.userId().toString();

        // Reading.
        for (TestAdmin reader : List.of(ownerUser, admin, auditor, viewer)) {
            reader.session().perform(get("/api/v1/devices")).andExpect(status().isOk());
            reader.session().perform(get("/api/v1/enrollment-codes")).andExpect(status().isOk());
            reader.session().perform(get("/api/v1/connections")).andExpect(status().isOk());
        }
        for (TestAdmin reader : List.of(ownerUser, admin, auditor)) {
            reader.session().perform(get("/api/v1/audit-events")).andExpect(status().isOk());
            reader.session().perform(get(USERS)).andExpect(status().isOk());
        }
        viewer.session().perform(get("/api/v1/audit-events")).andExpect(status().isForbidden());
        viewer.session().perform(get(USERS)).andExpect(status().isForbidden());

        // Managing console users: owners only.
        for (TestAdmin notOwner : List.of(admin, auditor, viewer)) {
            notOwner.session().perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "OWNER")))
                    .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("forbidden"));
            notOwner.session().perform(postJson(USERS + "/" + target + "/role", Map.of("role", "OWNER")))
                    .andExpect(status().isForbidden());
            for (String action : List.of("disable", "enable", "reset-sign-in")) {
                notOwner.session().perform(post(USERS + "/" + target + "/" + action)).andExpect(status().isForbidden());
            }
        }
        // Changing devices, codes and connections: owners and administrators, never the read-only roles.
        for (TestAdmin readOnly : List.of(auditor, viewer)) {
            readOnly.session().perform(postJson("/api/v1/enrollment-codes", Map.of())).andExpect(status().isForbidden());
            readOnly.session().perform(post("/api/v1/devices/" + pending.deviceId + "/approve"))
                    .andExpect(status().isForbidden());
        }
        admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of())).andExpect(status().isCreated());
        admin.session().perform(post("/api/v1/devices/" + pending.deviceId + "/approve")).andExpect(status().isOk());

        // Nothing about the viewer changed through all of that.
        JsonNode stillViewer = byId(ownerUser, viewer.userId());
        assertThat(stillViewer.get("role").asString()).isEqualTo("VIEWER");
        assertThat(stillViewer.get("enabled").asBoolean()).isTrue();
        assertThat(stillViewer.get("mfaEnabled").asBoolean()).isTrue();
    }

    @Test
    void aNewRoleTakesEffectAtOnce() throws Exception {
        TestAdmin ownerUser = newTenant("Role change");
        TestAdmin admin = added(ownerUser, "ADMIN");
        admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of())).andExpect(status().isCreated());

        ownerUser.session().perform(postJson(USERS + "/" + admin.userId() + "/role", Map.of("role", "viewer")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("VIEWER"));
        // The session made with the old role has ended.
        admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of())).andExpect(status().isUnauthorized());
        ConsoleSession again = signIn(admin);
        again.perform(get("/api/v1/auth/me")).andExpect(jsonPath("$.role").value("VIEWER"));
        again.perform(postJson("/api/v1/enrollment-codes", Map.of())).andExpect(status().isForbidden());

        JsonNode event = latest(ownerUser, "CONSOLE_USER_ROLE_CHANGED");
        assertThat(event.get("details").get("from").asString()).isEqualTo("ADMIN");
        assertThat(event.get("details").get("to").asString()).isEqualTo("VIEWER");

        ownerUser.session().perform(postJson(USERS + "/" + admin.userId() + "/role", Map.of("role", "VIEWER")))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("no_change"));
        // A second owner can manage users too.
        ownerUser.session().perform(postJson(USERS + "/" + admin.userId() + "/role", Map.of("role", "OWNER")))
                .andExpect(status().isOk());
        ConsoleSession promoted = signIn(admin);
        promoted.perform(postJson(USERS, Map.of("email", uniqueEmail("by-second-owner"), "role", "VIEWER")))
                .andExpect(status().isCreated());
    }

    @Test
    void aDisabledUserIsSignedOutAndCannotSignInUntilEnabled() throws Exception {
        TestAdmin ownerUser = newTenant("Disable");
        TestAdmin admin = added(ownerUser, "ADMIN");

        ownerUser.session().perform(post(USERS + "/" + admin.userId() + "/disable")).andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));
        admin.session().perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        clock.advance(Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), admin.password(),
                code(admin.mfaSecret())))).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_credentials"));
        ownerUser.session().perform(post(USERS + "/" + admin.userId() + "/disable")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("no_change"));

        ownerUser.session().perform(post(USERS + "/" + admin.userId() + "/enable")).andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true));
        signIn(admin).perform(get("/api/v1/auth/me")).andExpect(status().isOk());
        assertThat(latest(ownerUser, "CONSOLE_USER_DISABLED").get("outcome").asString()).isEqualTo("SUCCESS");
        assertThat(latest(ownerUser, "CONSOLE_USER_ENABLED").get("outcome").asString()).isEqualTo("SUCCESS");
    }

    @Test
    void aResetGivesANewTemporaryPasswordAndRemovesTwoStepSignIn() throws Exception {
        TestAdmin ownerUser = newTenant("Reset");
        TestAdmin lost = added(ownerUser, "ADMIN");
        ConsoleSession otherBrowser = signIn(lost);

        JsonNode reset = body(ownerUser.session().perform(post(USERS + "/" + lost.userId() + "/reset-sign-in"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store"))));
        String temporary = reset.get("temporaryPassword").asString();
        assertThat(temporary).hasSize(20).isNotEqualTo(lost.password());
        assertThat(reset.get("user").get("mfaEnabled").asBoolean()).isFalse();
        assertThat(reset.get("user").get("mustChangePassword").asBoolean()).isTrue();

        // Every session ended; the old password and authenticator no longer work.
        lost.session().perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        otherBrowser.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        clock.advance(Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(lost.email(), lost.password(),
                code(lost.mfaSecret())))).andExpect(status().isUnauthorized());
        // The temporary password opens only the setup, which includes a new authenticator.
        TestAdmin again = finishSetup(ownerUser.tenantId(), lost.userId(), lost.email(), temporary);
        assertThat(again.mfaSecret()).isNotEqualTo(lost.mfaSecret());
        again.session().perform(get("/api/v1/devices")).andExpect(status().isOk());
        assertThat(latest(ownerUser, "CONSOLE_USER_SIGN_IN_RESET").get("actorId").asString())
                .isEqualTo(ownerUser.userId().toString());
    }

    @Test
    void nobodyChangesTheirOwnAccountHere() throws Exception {
        TestAdmin ownerUser = newTenant("Own account");
        added(ownerUser, "OWNER"); // so the refusal is not about the last owner
        String self = USERS + "/" + ownerUser.userId();
        ownerUser.session().perform(postJson(self + "/role", Map.of("role", "VIEWER")))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("own_account"));
        for (String action : List.of("disable", "enable", "reset-sign-in")) {
            ownerUser.session().perform(post(self + "/" + action)).andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error").value("own_account"));
        }
        ownerUser.session().perform(get("/api/v1/auth/me")).andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("OWNER")).andExpect(jsonPath("$.mfaEnabled").value(true));
        assertThat(latest(ownerUser, "CONSOLE_USER_ROLE_CHANGED").get("reason").asString()).isEqualTo("own_account");
    }

    /**
     * Through the console an owner always keeps themselves, so only two owners acting on each other
     * at the same moment could remove the last owner. One of the two requests must fail.
     */
    @Test
    void twoOwnersDemotingEachOtherAtOnceLeaveOneOwner() throws Exception {
        TestAdmin first = newTenant("Owners at once");
        TestAdmin second = added(first, "OWNER");
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<Integer> a = pool.submit(() -> {
                start.await();
                return first.session().perform(postJson(USERS + "/" + second.userId() + "/role",
                        Map.of("role", "ADMIN"))).andReturn().getResponse().getStatus();
            });
            Future<Integer> b = pool.submit(() -> {
                start.await();
                return second.session().perform(postJson(USERS + "/" + first.userId() + "/role",
                        Map.of("role", "ADMIN"))).andReturn().getResponse().getStatus();
            });
            start.countDown();
            List<Integer> statuses = new ArrayList<>(List.of(a.get(30, TimeUnit.SECONDS), b.get(30, TimeUnit.SECONDS)));
            // One goes through. The other is refused: by the database (409), or, if it started after
            // the first had committed, because its owner is no longer an owner (401).
            assertThat(statuses).containsOnlyOnce(200);
            statuses.remove(Integer.valueOf(200));
            assertThat(statuses.get(0)).isIn(401, 409);
        } finally {
            pool.shutdownNow();
        }
        assertThat(owner.sql("SELECT count(*) FROM admin_users WHERE tenant_id = :t AND role = 'OWNER' AND enabled")
                .param("t", first.tenantId()).query(Long.class).single()).isEqualTo(1);
    }

    /** The database's last-owner refusal reaches the caller as 409 last_owner, and is audited. */
    @Test
    void theLastOwnerRefusalIsAClearConflict() throws Exception {
        TestAdmin first = newTenant("Last owner");
        TestAdmin second = added(first, "OWNER");
        // As if the acting owner had lost their role a moment before: the database still refuses.
        owner.sql("UPDATE admin_users SET role = 'ADMIN' WHERE id = :id").param("id", first.userId()).update();
        AdminPrincipal acting = new AdminPrincipal(first.userId(), first.tenantId(), AdminRole.OWNER, first.email());
        for (Runnable change : List.<Runnable>of(() -> service.disable(acting, second.userId()),
                () -> service.changeRole(acting, second.userId(), "VIEWER"))) {
            assertThatThrownBy(change::run).isInstanceOfSatisfying(ApiException.class, e -> {
                assertThat(e.status()).isEqualTo(HttpStatus.CONFLICT);
                assertThat(e.error()).isEqualTo("last_owner");
            });
        }
        assertThat(owner.sql("SELECT role || ' ' || enabled FROM admin_users WHERE id = :id")
                .param("id", second.userId()).query(String.class).single()).isEqualTo("OWNER true");
        assertThat(owner.sql("""
                        SELECT reason FROM audit_events WHERE tenant_id = :t AND outcome = 'FAILURE'
                        ORDER BY seq DESC LIMIT 1""").param("t", first.tenantId()).query(String.class).single())
                .isEqualTo("last_owner");
    }

    @Test
    void anUnknownUserIsNotFound() throws Exception {
        TestAdmin ownerUser = newTenant("Unknown user");
        for (String action : List.of("disable", "enable", "reset-sign-in")) {
            ownerUser.session().perform(post(USERS + "/" + UUID.randomUUID() + "/" + action))
                    .andExpect(status().isNotFound()).andExpect(jsonPath("$.error").value("not_found"));
        }
        ownerUser.session().perform(postJson(USERS + "/" + UUID.randomUUID() + "/role", Map.of("role", "VIEWER")))
                .andExpect(status().isNotFound());
    }

    // ---- Helpers -------------------------------------------------------------------------------

    /** A console user added through the API by {@code by}, after their first-sign-in setup. */
    private TestAdmin added(TestAdmin by, String role) throws Exception {
        String email = uniqueEmail(role.toLowerCase());
        JsonNode created = body(by.session().perform(postJson(USERS, Map.of("email", email, "role", role)))
                .andExpect(status().isCreated()));
        UUID id = UUID.fromString(created.get("user").get("id").asString());
        return finishSetup(by.tenantId(), id, email, created.get("temporaryPassword").asString());
    }

    private JsonNode byId(TestAdmin reader, UUID id) throws Exception {
        for (JsonNode u : body(reader.session().perform(get(USERS)).andExpect(status().isOk()))) {
            if (u.get("id").asString().equals(id.toString())) {
                return u;
            }
        }
        throw new AssertionError("no console user " + id);
    }

    /** The newest audit event of an action in the tenant, as the console's audit log shows it. */
    private JsonNode latest(TestAdmin reader, String action) throws Exception {
        for (JsonNode e : body(reader.session().perform(get("/api/v1/audit-events").param("limit", "200"))
                .andExpect(status().isOk()))) {
            if (e.get("action").asString().equals(action)) {
                return e;
            }
        }
        throw new AssertionError("no audit event " + action);
    }
}
