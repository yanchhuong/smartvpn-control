package com.smartaxus.vpn.local.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.smartaxus.vpn.local.support.ConsoleSession;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestAdmin;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** Local sign-in (D-SVPN-023): password, required one-time code, sessions, CSRF, rate limits. */
class AuthTest extends IntegrationTest {

    private static final String USERS = "/api/v1/local-users";
    private static final String AUDIT = "/api/v1/audit-events";

    @Test
    void firstSignInForcesANewPasswordAndTwoStepSignInBeforeAnythingElse() throws Exception {
        String[] fresh = newUnfinishedOwner();
        ConsoleSession s = browser();

        // The temporary password signs in, but only into the setup.
        s.perform(postJson("/api/v1/auth/login", Map.of("email", fresh[0], "password", fresh[1])))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.setupRequired[0]").value("password"))
                .andExpect(jsonPath("$.setupRequired[1]").value("mfa"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
        s.perform(get(USERS)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));
        s.perform(get(AUDIT)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));
        s.perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "VIEWER")))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("setup_required"));

        // Two-step sign-in cannot be set up under the temporary password.
        s.perform(post("/api/v1/auth/mfa/setup")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("password_change_required"));

        // The new password must be long enough and different.
        s.perform(postJson("/api/v1/auth/password", Map.of("currentPassword", fresh[1], "newPassword", "short")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("weak_password"));
        s.perform(postJson("/api/v1/auth/password", Map.of("currentPassword", fresh[1], "newPassword", fresh[1])))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("weak_password"));
        s.perform(postJson("/api/v1/auth/password", Map.of("currentPassword", "not the password",
                "newPassword", PASSWORD))).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("invalid_current_password"));
        s.perform(postJson("/api/v1/auth/password", Map.of("currentPassword", fresh[1], "newPassword", PASSWORD)))
                .andExpect(status().isNoContent());

        // Still not allowed in: two-step sign-in is required for every local user.
        s.perform(get(USERS)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));
        JsonNode setup = body(s.perform(post("/api/v1/auth/mfa/setup")).andExpect(status().isOk()));
        byte[] secret = Base32.decode(setup.get("secret").asString());
        assertThat(secret).hasSize(Totp.SECRET_BYTES);
        assertThat(setup.get("otpauthUri").asString()).startsWith("otpauth://totp/Smart%20VPN%20Local%20Server:");
        s.perform(postJson("/api/v1/auth/mfa/confirm", Map.of("code", "000000".equals(code(secret)) ? "000001"
                : "000000"))).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_mfa_code"));
        s.perform(postJson("/api/v1/auth/mfa/confirm", Map.of("code", code(secret)))).andExpect(status().isOk())
                .andExpect(jsonPath("$.setupRequired").isEmpty());

        // Now the dashboard works.
        s.perform(get(USERS)).andExpect(status().isOk());
        s.perform(get(AUDIT)).andExpect(status().isOk());
        // And the secret cannot be replaced from a signed-in session.
        s.perform(post("/api/v1/auth/mfa/setup")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("mfa_already_set_up"));

        // The stored secret is encrypted, and the password is a bcrypt hash.
        Map<String, Object> row = owner.sql("SELECT password_hash, mfa_secret FROM admin_users WHERE email = :e")
                .param("e", fresh[0]).query().singleRow();
        assertThat((String) row.get("password_hash")).startsWith("{bcrypt}$2").doesNotContain(PASSWORD);
        byte[] stored = (byte[]) row.get("mfa_secret");
        assertThat(stored).hasSizeGreaterThan(Totp.SECRET_BYTES);
        assertThat(HexFormat.of().formatHex(stored)).doesNotContain(HexFormat.of().formatHex(secret));
    }

    @Test
    void signInNeedsThePasswordAndAFreshOneTimeCode() throws Exception {
        TestAdmin admin = newOwner();
        clock.advance(Duration.ofSeconds(60));
        ConsoleSession s = browser();

        // Wrong password and unknown email get the same answer.
        String wrong = s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), "wrong password!", null)))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        String unknown = s.perform(postJson("/api/v1/auth/login", loginBody(uniqueEmail("nobody"), PASSWORD, null)))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        assertThat(wrong).isEqualTo(unknown).contains("invalid_credentials");

        // The right password alone is not enough.
        s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, null)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("mfa_required"));
        s.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        String code = code(admin.mfaSecret());
        s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD,
                "000000".equals(code) ? "000001" : "000000")))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_mfa_code"));

        // With the code: signed in, with a new session and a new CSRF token.
        String csrfBefore = s.cookie("XSRF-TOKEN");
        s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, code)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.email").value(admin.email()))
                .andExpect(jsonPath("$.role").value("OWNER")).andExpect(jsonPath("$.mfaEnabled").value(true))
                .andExpect(jsonPath("$.tenantId").doesNotExist());
        assertThat(s.cookie("XSRF-TOKEN")).isNotBlank().isNotEqualTo(csrfBefore);
        s.perform(get("/api/v1/auth/me")).andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(admin.userId().toString()));

        // The same code does not work a second time, from any browser.
        ConsoleSession other = browser();
        other.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, code)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_mfa_code"));

        // Sign-out ends the session.
        s.perform(post("/api/v1/auth/logout")).andExpect(status().isNoContent());
        s.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());

        assertThat(owner.sql("""
                        SELECT action || ':' || outcome || ':' || coalesce(reason, '') FROM audit_events
                        WHERE actor_id = :id AND action IN ('LOGIN', 'LOGOUT') ORDER BY seq""")
                .param("id", admin.userId()).query(String.class).list())
                .containsSubsequence("LOGIN:FAILURE:bad_password", "LOGIN:FAILURE:bad_mfa_code", "LOGIN:SUCCESS:",
                        "LOGIN:FAILURE:bad_mfa_code", "LOGOUT:SUCCESS:");
    }

    @Test
    void everyChangeNeedsTheCsrfToken() throws Exception {
        TestAdmin admin = newOwner();
        ConsoleSession s = signIn(admin).withoutCsrfHeader();
        s.perform(get(USERS)).andExpect(status().isOk()); // reading needs none
        s.perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "VIEWER")))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("csrf_invalid"));
        s.perform(post("/api/v1/auth/logout")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("csrf_invalid"));
        // Sign-in itself too.
        ConsoleSession fresh = browser().withoutCsrfHeader();
        fresh.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, null)))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("csrf_invalid"));
    }

    @Test
    void aNewPasswordEndsTheUsersOtherSessions() throws Exception {
        TestAdmin admin = newOwner();
        ConsoleSession first = signIn(admin);
        ConsoleSession second = signIn(admin);
        String newPassword = "a different long password";
        second.perform(postJson("/api/v1/auth/password",
                Map.of("currentPassword", PASSWORD, "newPassword", newPassword))).andExpect(status().isNoContent());
        second.perform(get("/api/v1/auth/me")).andExpect(status().isOk()); // the one that changed it goes on
        first.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        admin.session().perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());

        // The old password no longer signs in.
        clock.advance(Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD,
                code(admin.mfaSecret())))).andExpect(status().isUnauthorized());
        browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), newPassword,
                code(admin.mfaSecret())))).andExpect(status().isOk());
    }

    @Test
    void aSessionEndsWhenTheUserIsDisabledOrItIsTooOld() throws Exception {
        newOwner(); // the server keeps an enabled owner (DatabaseRulesTest), so the one disabled here is not it
        TestAdmin disabled = newUser("ADMIN");
        owner.sql("UPDATE admin_users SET enabled = false WHERE id = :id").param("id", disabled.userId()).update();
        disabled.session().perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        clock.advance(Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(disabled.email(), PASSWORD,
                code(disabled.mfaSecret())))).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_credentials"));

        TestAdmin old = newUser("AUDITOR");
        ConsoleSession s = signIn(old);
        clock.advance(Duration.ofHours(11));
        s.perform(get("/api/v1/auth/me")).andExpect(status().isOk());
        clock.advance(Duration.ofHours(2));
        s.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void aRoleChangeEndsTheSessionSoItCannotKeepOldRights() throws Exception {
        newOwner();
        TestAdmin admin = newUser("ADMIN");
        admin.session().perform(get(USERS)).andExpect(status().isOk());
        owner.sql("UPDATE admin_users SET role = 'VIEWER' WHERE id = :id").param("id", admin.userId()).update();
        admin.session().perform(get(USERS)).andExpect(status().isUnauthorized());
    }

    @Test
    void failedSignInsAreLimitedPerEmail() throws Exception {
        TestAdmin admin = newOwner();
        clock.advance(Duration.ofMinutes(20)); // a fresh window
        for (int i = 0; i < 5; i++) {
            browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), "wrong password " + i, null)))
                    .andExpect(status().isUnauthorized());
        }
        // The sixth attempt is refused before the password is looked at, even the right one.
        browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD,
                code(admin.mfaSecret())))).andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After")).andExpect(jsonPath("$.error").value("rate_limited"));
        // Other users are not affected.
        TestAdmin other = newUser("ADMIN");
        signIn(other);
        // After the window, the user can sign in again.
        clock.advance(Duration.ofMinutes(16));
        browser().perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD,
                code(admin.mfaSecret())))).andExpect(status().isOk());
        // The counters hold hashes, not emails.
        assertThat(owner.sql("SELECT count(*) FROM rate_limits WHERE encode(bucket, 'escape') LIKE '%example%'")
                .query(Long.class).single()).isZero();
    }

    @Test
    void aBurstOfParallelGuessesCannotSlipPastTheLimit() throws Exception {
        TestAdmin admin = newOwner();
        clock.advance(Duration.ofMinutes(20)); // a fresh window
        int guesses = 40;
        List<ConsoleSession> browsers = new ArrayList<>();
        for (int i = 0; i < guesses; i++) {
            browsers.add(browser()); // each from its own address: only the email's limit is in play
        }
        ExecutorService pool = Executors.newFixedThreadPool(16);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();
        for (ConsoleSession b : browsers) {
            results.add(pool.submit(() -> {
                go.await();
                return b.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), "a wrong guess", null)))
                        .andReturn().getResponse().getStatus();
            }));
        }
        go.countDown();
        List<Integer> statuses = new ArrayList<>();
        for (Future<Integer> f : results) {
            statuses.add(f.get());
        }
        pool.shutdown();
        // Exactly the allowed five were looked at; every other guess was refused unexamined.
        assertThat(statuses.stream().filter(code -> code == 401).count()).isEqualTo(5);
        assertThat(statuses.stream().filter(code -> code == 429).count()).isEqualTo(guesses - 5);
        assertThat(owner.sql("SELECT count(*) FROM audit_events WHERE actor_id = :id AND reason = 'bad_password'")
                .param("id", admin.userId()).query(Long.class).single()).isEqualTo(5);
    }

    @Test
    void correctSignInsAreNeverCounted() throws Exception {
        TestAdmin admin = newOwner();
        clock.advance(Duration.ofMinutes(20));
        // Far more correct sign-ins than the limit of failures, each in two steps as the dashboard does it.
        for (int i = 0; i < 8; i++) {
            clock.advance(Duration.ofSeconds(30));
            ConsoleSession s = browser();
            s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, null)))
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("mfa_required"));
            s.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), PASSWORD, code(admin.mfaSecret()))))
                    .andExpect(status().isOk());
        }
    }

    @Test
    void failedSignInsAreLimitedPerAddress() throws Exception {
        clock.advance(Duration.ofMinutes(20));
        ConsoleSession attacker = browser();
        for (int i = 0; i < 20; i++) {
            attacker.perform(postJson("/api/v1/auth/login", loginBody(uniqueEmail("guess"), "some password", null)))
                    .andExpect(status().isUnauthorized());
        }
        attacker.perform(postJson("/api/v1/auth/login", loginBody(uniqueEmail("guess"), "some password", null)))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void requestsWithUnknownFieldsOrNoBodyAreRefused() throws Exception {
        TestAdmin admin = newOwner();
        browser().perform(postJson("/api/v1/auth/login", Map.of("email", admin.email(), "password", PASSWORD,
                "remember", true))).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("bad_request"));
        browser().perform(postJson("/api/v1/auth/login", "{")).andExpect(status().isBadRequest());
        browser().perform(postJson("/api/v1/auth/login", Map.of("email", admin.email())))
                .andExpect(status().isBadRequest());
        // A body far larger than the API ever needs.
        browser().perform(postJson("/api/v1/auth/login", Map.of("email", admin.email(), "password",
                "x".repeat(20_000)))).andExpect(status().isContentTooLarge());
    }

    @Test
    void nothingIsReachableWithoutSigningIn() throws Exception {
        ConsoleSession s = browser();
        s.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("unauthorized"));
        s.perform(get(USERS)).andExpect(status().isUnauthorized());
        s.perform(get(AUDIT)).andExpect(status().isUnauthorized());
        s.perform(postJson(USERS, Map.of("email", uniqueEmail("x"), "role", "OWNER")))
                .andExpect(status().isUnauthorized());
        // Outside the dashboard API only the health check answers. There is no device API here.
        mvc.perform(get("/actuator/health")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP")).andExpect(jsonPath("$.components").doesNotExist());
        mvc.perform(get("/actuator/env")).andExpect(status().isUnauthorized());
        mvc.perform(get("/")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v2/anything")).andExpect(status().isUnauthorized());
        mvc.perform(postJson("/api/device/v1/enroll", Map.of())).andExpect(status().isUnauthorized());
    }
}
