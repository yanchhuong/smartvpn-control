package com.smartaxus.vpn.cloud.operator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.smartaxus.vpn.cloud.support.ConsoleSession;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDatabase;
import org.junit.jupiter.api.Test;

/** The operator commands: how the schema, the API's role, tenants and their first owners come to be, and sign-in resets. */
class OperatorTest extends IntegrationTest {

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
    void createTenantMakesAnOwnerWhoMustFinishSetup() throws Exception {
        String email = uniqueEmail("Operator.Made");
        assertThat(run(ownerEnv(), "create-tenant", "--name", "Operator Tenant", "--admin-email", email)).isZero();
        String printed = out.toString(StandardCharsets.UTF_8);
        assertThat(printed).contains("Tenant created: ").contains("Owner: " + email.toLowerCase());
        Matcher m = Pattern.compile("Temporary password \\(shown once[^:]*\\): (\\S{20})").matcher(printed);
        assertThat(m.find()).isTrue();
        String temporary = m.group(1);

        // It signs in (the email is not case-sensitive), into the setup only.
        ConsoleSession s = browser();
        s.perform(postJson("/api/v1/auth/login", Map.of("email", email.toUpperCase(), "password", temporary)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mustChangePassword").value(true))
                .andExpect(jsonPath("$.mfaEnabled").value(false)).andExpect(jsonPath("$.role").value("OWNER"));
        s.perform(get("/api/v1/devices")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));

        // The password is stored hashed, and the creation is in the audit log, by the operator.
        assertThat(owner.sql("SELECT password_hash FROM admin_users WHERE email = :e")
                .param("e", email.toLowerCase()).query(String.class).single()).startsWith("{bcrypt}")
                .doesNotContain(temporary);
        assertThat(owner.sql("""
                        SELECT a.action FROM audit_events a JOIN admin_users u ON u.tenant_id = a.tenant_id
                        WHERE u.email = :e AND a.actor_type = 'OPERATOR' ORDER BY a.seq""")
                .param("e", email.toLowerCase()).query(String.class).list())
                .containsExactly("TENANT_CREATED", "ADMIN_CREATED");

        // The same email cannot be used twice, and nothing is half-created.
        long tenants = owner.sql("SELECT count(*) FROM tenants").query(Long.class).single();
        assertThat(run(ownerEnv(), "create-tenant", "--name", "Twice", "--admin-email", email)).isEqualTo(1);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("already exists").doesNotContain("duplicate key");
        assertThat(out.toString(StandardCharsets.UTF_8)).doesNotContain("Temporary password");
        assertThat(owner.sql("SELECT count(*) FROM tenants").query(Long.class).single()).isEqualTo(tenants);
    }

    @Test
    void wrongUsageIsRefusedAndPasswordsAreNeverTakenFromTheCommandLine() {
        assertThat(Operator.isCommand("migrate")).isTrue();
        assertThat(Operator.isCommand("create-tenant")).isTrue();
        assertThat(Operator.isCommand("reset-user")).isTrue();
        assertThat(Operator.isCommand("--server.port=8080")).isFalse();

        assertThat(run(ownerEnv(), "create-tenant", "--name", "No email")).isEqualTo(2);
        assertThat(run(ownerEnv(), "create-tenant", "--name", "X", "--admin-email", "a@example.test", "--password",
                "from-the-command-line")).isEqualTo(2);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("unexpected argument: --password")
                .doesNotContain("from-the-command-line");
        assertThat(run(ownerEnv(), "create-tenant", "--name", "X", "--admin-email", "not-an-email")).isEqualTo(2);
        assertThat(run(ownerEnv(), "migrate", "--now")).isEqualTo(2);
        assertThat(run(Map.of(), "migrate")).isEqualTo(2);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("SMARTVPN_DB_URL is not set");
        assertThat(run(Map.of(), "help")).isZero();
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("migrate").contains("create-tenant");
    }

    @Test
    void resetUserGivesANewTemporaryPasswordAndRequiresTwoStepSignInAgain() throws Exception {
        TestAdmin locked = newTenant("Lost authenticator");
        ConsoleSession before = signIn(locked);

        assertThat(run(ownerEnv(), "reset-user", "--email", locked.email().toUpperCase())).isZero();
        String printed = out.toString(StandardCharsets.UTF_8);
        assertThat(printed).contains("Sign-in reset: " + locked.email()).contains(locked.tenantId().toString());
        Matcher m = Pattern.compile("Temporary password \\(shown once[^:]*\\): (\\S{20})").matcher(printed);
        assertThat(m.find()).isTrue();
        String temporary = m.group(1);

        // Every session of the user ended; the old password and authenticator no longer work.
        before.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        locked.session().perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized());
        clock.advance(java.time.Duration.ofSeconds(30));
        browser().perform(postJson("/api/v1/auth/login", loginBody(locked.email(), locked.password(),
                code(locked.mfaSecret())))).andExpect(status().isUnauthorized());
        // The temporary password opens only the setup, with two-step sign-in to set up again.
        ConsoleSession s = browser();
        s.perform(postJson("/api/v1/auth/login", Map.of("email", locked.email(), "password", temporary)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mustChangePassword").value(true))
                .andExpect(jsonPath("$.mfaEnabled").value(false)).andExpect(jsonPath("$.role").value("OWNER"));
        s.perform(get("/api/v1/devices")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("setup_required"));
        assertThat(owner.sql("""
                        SELECT actor_type FROM audit_events
                        WHERE target_id = :id AND action = 'CONSOLE_USER_SIGN_IN_RESET'""")
                .param("id", locked.userId()).query(String.class).list()).containsExactly("OPERATOR");

        // An unknown email changes nothing and prints no password.
        assertThat(run(ownerEnv(), "reset-user", "--email", "nobody-" + TestDatabase.randomHex(4) + "@example.test"))
                .isEqualTo(1);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("No console user has this email");
        assertThat(out.toString(StandardCharsets.UTF_8)).doesNotContain("Temporary password");
        assertThat(run(ownerEnv(), "reset-user")).isEqualTo(2);
        assertThat(run(ownerEnv(), "reset-user", "--email", locked.email(), "--password", "x")).isEqualTo(2);
    }

    /** D-SVPN-019: the online signing key is made on the server, kept there, and only its public half shown. */
    @Test
    void createSigningKeyWritesAnOwnerOnlyKeyAndPrintsOnlyItsPublicHalf() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("operator-signing");
        java.nio.file.Path file = dir.resolve("online.key");
        assertThat(run(Map.of(), "create-signing-key", "--out", file.toString())).isZero();
        String printed = out.toString(StandardCharsets.UTF_8);
        String pem = java.nio.file.Files.readString(file);
        assertThat(java.nio.file.attribute.PosixFilePermissions.toString(java.nio.file.Files.getPosixFilePermissions(file)))
                .isEqualTo("rw-------");
        Matcher publicKey = Pattern.compile("Public key: (\\S{43})").matcher(printed);
        Matcher keyId = Pattern.compile("Key ID: +(\\S{43})").matcher(printed);
        assertThat(publicKey.find()).isTrue();
        assertThat(keyId.find()).isTrue();
        byte[] raw = com.smartaxus.vpn.cloud.signing.SigningKeys.decode(publicKey.group(1));
        assertThat(com.smartaxus.vpn.cloud.signing.SigningKeys.matches(
                com.smartaxus.vpn.cloud.signing.SigningKeyFile.read(file), raw)).isTrue();
        assertThat(keyId.group(1)).isEqualTo(com.smartaxus.vpn.cloud.signing.SigningKeys.keyId(raw));
        // The private key is never printed.
        pem.lines().filter(l -> !l.startsWith("-----"))
                .forEach(l -> assertThat(printed + err.toString(StandardCharsets.UTF_8)).doesNotContain(l));

        // An existing key file is never replaced.
        assertThat(run(Map.of(), "create-signing-key", "--out", file.toString())).isEqualTo(1);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("already exists");
        assertThat(java.nio.file.Files.readString(file)).isEqualTo(pem);
        assertThat(run(Map.of(), "create-signing-key")).isEqualTo(2);
        assertThat(run(Map.of(), "create-signing-key", "--out", dir.resolve("b.key").toString(), "--print-private"))
                .isEqualTo(2);
        assertThat(java.nio.file.Files.exists(dir.resolve("b.key"))).isFalse();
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
