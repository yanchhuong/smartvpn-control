package com.smartaxus.vpn.local.operator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.smartaxus.vpn.local.support.ConsoleSession;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestAdmin;
import com.smartaxus.vpn.local.support.TestDatabase;
import org.junit.jupiter.api.Test;

/** The operator commands: how the schema, the API's role and the first owner come to be, and sign-in resets. */
class OperatorTest extends IntegrationTest {

    private static final Pattern TEMPORARY = Pattern.compile("Temporary password \\(shown once[^:]*\\): (\\S{20})");

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(Map<String, String> env, String... args) {
        out.reset();
        err.reset();
        return Operator.run(args, env, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private static Map<String, String> ownerEnv() {
        return Map.of("SMARTVPN_DB_URL", TestDatabase.jdbcUrl(), "SMARTVPN_DB_OWNER_USER", TestDatabase.OWNER,
                "SMARTVPN_DB_API_USER", TestDatabase.API_ROLE, "SMARTVPN_DB_API_PASSWORD",
                TestDatabase.apiPassword());
    }

    @Test
    void createOwnerMakesTheFirstOwnerWhoMustFinishSetup() throws Exception {
        String email = uniqueEmail("Operator.Made");
        assertThat(run(ownerEnv(), "create-owner", "--email", email)).as(err.toString(StandardCharsets.UTF_8))
                .isZero();
        String printed = out.toString(StandardCharsets.UTF_8);
        assertThat(printed).contains("Owner created: " + email.toLowerCase());
        Matcher m = TEMPORARY.matcher(printed);
        assertThat(m.find()).isTrue();
        String temporary = m.group(1);

        // It signs in (the email is not case-sensitive), into the setup only.
        ConsoleSession s = browser();
        s.perform(postJson("/api/v1/auth/login", Map.of("email", email.toUpperCase(), "password", temporary)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mustChangePassword").value(true))
                .andExpect(jsonPath("$.mfaEnabled").value(false)).andExpect(jsonPath("$.role").value("OWNER"));
        s.perform(get("/api/v1/local-users")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));

        // The password is stored hashed, and the creation is in the audit log, by the operator.
        String id = owner.sql("SELECT id::text FROM admin_users WHERE email = :e").param("e", email.toLowerCase())
                .query(String.class).single();
        assertThat(owner.sql("SELECT password_hash FROM admin_users WHERE id = CAST(:id AS uuid)").param("id", id)
                .query(String.class).single()).startsWith("{bcrypt}").doesNotContain(temporary);
        assertThat(owner.sql("""
                        SELECT action || ' ' || (details ->> 'role') FROM audit_events
                        WHERE target_id = CAST(:id AS uuid) AND actor_type = 'OPERATOR' ORDER BY seq""")
                .param("id", id).query(String.class).list()).containsExactly("LOCAL_USER_CREATED OWNER");

        // Only the first owner: once a local user exists, create-owner changes nothing and prints no password.
        long users = owner.sql("SELECT count(*) FROM admin_users").query(Long.class).single();
        assertThat(run(ownerEnv(), "create-owner", "--email", uniqueEmail("second"))).isEqualTo(1);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("already has local users")
                .contains("Nothing was created");
        assertThat(out.toString(StandardCharsets.UTF_8)).doesNotContain("Temporary password");
        assertThat(owner.sql("SELECT count(*) FROM admin_users").query(Long.class).single()).isEqualTo(users);
    }

    @Test
    void wrongUsageIsRefusedAndPasswordsAreNeverTakenFromTheCommandLine() {
        assertThat(Operator.isCommand("migrate")).isTrue();
        assertThat(Operator.isCommand("create-owner")).isTrue();
        assertThat(Operator.isCommand("reset-user")).isTrue();
        assertThat(Operator.isCommand("create-tenant")).isFalse();
        assertThat(Operator.isCommand("--server.port=8090")).isFalse();

        assertThat(run(ownerEnv(), "create-owner")).isEqualTo(2);
        assertThat(run(ownerEnv(), "create-owner", "--email", "a@example.test", "--password",
                "from-the-command-line")).isEqualTo(2);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("unexpected argument: --password")
                .doesNotContain("from-the-command-line");
        assertThat(run(ownerEnv(), "create-owner", "--email", "not-an-email")).isEqualTo(2);
        assertThat(run(ownerEnv(), "migrate", "--now")).isEqualTo(2);
        assertThat(run(Map.of(), "migrate")).isEqualTo(2);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("SMARTVPN_DB_URL is not set");
        assertThat(run(Map.of(), "help")).isZero();
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("migrate").contains("create-owner")
                .contains("reset-user");
        // Nothing was created by any of that.
        assertThat(owner.sql("SELECT count(*) FROM admin_users").query(Long.class).single()).isZero();
    }

    @Test
    void resetUserGivesANewTemporaryPasswordAndRequiresTwoStepSignInAgain() throws Exception {
        TestAdmin locked = newOwner();
        ConsoleSession before = signIn(locked);

        assertThat(run(ownerEnv(), "reset-user", "--email", locked.email().toUpperCase())).isZero();
        String printed = out.toString(StandardCharsets.UTF_8);
        assertThat(printed).contains("Sign-in reset: " + locked.email());
        Matcher m = TEMPORARY.matcher(printed);
        assertThat(m.find()).isTrue();
        String temporary = m.group(1);

        // Every session of the user ended; the old password and authenticator no longer work.
        before.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        locked.session().perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        clock.advance(Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(locked.email(), locked.password(),
                code(locked.mfaSecret())))).andExpect(status().isUnauthorized());
        // The temporary password opens only the setup, with two-step sign-in to set up again.
        ConsoleSession s = browser();
        s.perform(postJson("/api/v1/auth/login", Map.of("email", locked.email(), "password", temporary)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mustChangePassword").value(true))
                .andExpect(jsonPath("$.mfaEnabled").value(false)).andExpect(jsonPath("$.role").value("OWNER"));
        s.perform(get("/api/v1/local-users")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));
        assertThat(owner.sql("""
                        SELECT actor_type FROM audit_events
                        WHERE target_id = :id AND action = 'LOCAL_USER_SIGN_IN_RESET'""")
                .param("id", locked.userId()).query(String.class).list()).containsExactly("OPERATOR");

        // An unknown email changes nothing and prints no password.
        assertThat(run(ownerEnv(), "reset-user", "--email", "nobody-" + TestDatabase.randomHex(4) + "@example.test"))
                .isEqualTo(1);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("No local user has this email");
        assertThat(out.toString(StandardCharsets.UTF_8)).doesNotContain("Temporary password");
        assertThat(run(ownerEnv(), "reset-user")).isEqualTo(2);
        assertThat(run(ownerEnv(), "reset-user", "--email", locked.email(), "--password", "x")).isEqualTo(2);
    }

    @Test
    void migrateIsSafeToRunAgainAndPrintsNoPassword() {
        assertThat(run(ownerEnv(), "migrate")).isZero();
        String printed = out.toString(StandardCharsets.UTF_8) + err.toString(StandardCharsets.UTF_8);
        assertThat(printed).contains("Migrations applied: 0").contains("API role " + TestDatabase.API_ROLE
                + ": checked").doesNotContain(TestDatabase.apiPassword());
        // It names the version the schema is at, also when there was nothing to apply.
        assertThat(printed).containsPattern("Schema version: \\d+\\.").doesNotContain("null");
    }
}
