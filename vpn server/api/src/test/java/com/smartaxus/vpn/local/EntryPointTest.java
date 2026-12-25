package com.smartaxus.vpn.local;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import com.smartaxus.vpn.local.support.TestDatabase;
import org.junit.jupiter.api.Test;

/**
 * The program as an operator starts it: a separate process, its own exit code, its own output.
 * The other tests call the same code inside the test process, where the tests' quiet logging setup
 * hides what a real run prints. Here the test classes (and that setup) are left off the class path.
 */
class EntryPointTest {

    private record Run(int exitCode, String out, String err) {

        String all() {
            return out + err;
        }
    }

    private static Run run(Map<String, String> env, String... args) throws Exception {
        return run(null, env, args);
    }

    /**
     * @param mustNotPrint text that means the run has already gone wrong (a server that should have
     *        refused to start says it started): the test fails at once instead of waiting it out
     */
    private static Run run(String mustNotPrint, Map<String, String> env, String... args) throws Exception {
        String classPath = Arrays.stream(System.getProperty("surefire.test.class.path",
                        System.getProperty("java.class.path")).split(File.pathSeparator))
                .filter(entry -> !entry.isBlank())
                .filter(entry -> !Path.of(entry).getFileName().toString().equals("test-classes"))
                .collect(Collectors.joining(File.pathSeparator));
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
                .toString(), "-cp", classPath, LocalServerApplication.class.getName()));
        command.addAll(List.of(args));
        ProcessBuilder builder = new ProcessBuilder(command);
        // Only the settings given here: nothing from the machine the tests run on.
        builder.environment().keySet().removeIf(name -> name.startsWith("SMARTVPN_") || name.startsWith("SERVER_")
                || name.startsWith("SPRING_") || name.startsWith("MANAGEMENT_") || name.startsWith("LOGGING_"));
        builder.environment().putAll(env);
        Path dir = Files.createTempDirectory("smartvpn-local-entry");
        Path out = dir.resolve("out.txt");
        Path err = dir.resolve("err.txt");
        builder.redirectOutput(out.toFile()).redirectError(err.toFile());
        Process process = builder.start();
        try {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(90);
            while (!process.waitFor(200, TimeUnit.MILLISECONDS)) {
                if (mustNotPrint != null && Files.readString(out).contains(mustNotPrint)) {
                    throw new AssertionError("the program printed \"" + mustNotPrint + "\" and kept running");
                }
                if (System.nanoTime() > deadline) {
                    throw new AssertionError("still running after 90 seconds: " + String.join(" ", args));
                }
            }
            return new Run(process.exitValue(), Files.readString(out), Files.readString(err));
        } finally {
            process.destroyForcibly();
            Files.deleteIfExists(out);
            Files.deleteIfExists(err);
            Files.deleteIfExists(dir);
        }
    }

    private static Map<String, String> ownerEnv() {
        return Map.of("SMARTVPN_DB_URL", TestDatabase.jdbcUrl(), "SMARTVPN_DB_OWNER_USER", TestDatabase.OWNER,
                "SMARTVPN_DB_API_USER", TestDatabase.API_ROLE, "SMARTVPN_DB_API_PASSWORD",
                TestDatabase.apiPassword());
    }

    /** Settings for starting the API as the limited role, with a key file in {@code keys}. */
    private static Map<String, String> apiEnv(Path keys) {
        Map<String, String> env = new HashMap<>(Map.of("SMARTVPN_DB_URL", TestDatabase.jdbcUrl(),
                "SMARTVPN_DB_API_USER", TestDatabase.API_ROLE, "SMARTVPN_DB_API_PASSWORD", TestDatabase.apiPassword(),
                "SERVER_PORT", "0", "SMARTVPN_MFA_KEY_FILE", keys.resolve("mfa.key").toString(),
                "SMARTVPN_KEY_DIR", TestDatabase.identityKeyDir()));
        return env;
    }

    @Test
    void migratePrintsItsResultAndNothingElse() throws Exception {
        Run run = run(ownerEnv(), "migrate");
        assertThat(run.exitCode()).as(run.all()).isZero();
        assertThat(run.out().lines().toList()).hasSize(2);
        assertThat(run.out()).containsPattern("Migrations applied: 0\\. Schema version: \\d+\\.")
                .contains("API role " + TestDatabase.API_ROLE + ": checked, password set.");
        assertThat(run.err()).isEmpty();
        assertThat(run.all()).doesNotContain(TestDatabase.apiPassword());
    }

    @Test
    void wrongUsageExitsWithTwoAndSaysWhy() throws Exception {
        Run run = run(Map.of(), "migrate");
        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).startsWith("error: the environment variable SMARTVPN_DB_URL is not set");
        assertThat(run.out()).isEmpty();

        Run help = run(Map.of(), "help");
        assertThat(help.exitCode()).isZero();
        assertThat(help.out()).contains("migrate").contains("create-owner").contains("reset-user");
    }

    @Test
    void createOwnerPrintsTheTemporaryPasswordOnceAndNothingElse() throws Exception {
        TestDatabase.reset(); // a newly installed Local Server
        String email = "entry-" + TestDatabase.randomHex(6) + "@example.test";
        Run run = run(ownerEnv(), "create-owner", "--email", email);
        assertThat(run.exitCode()).as(run.err()).isZero();
        List<String> lines = run.out().lines().toList();
        assertThat(lines).hasSize(2);
        assertThat(lines.get(0)).isEqualTo("Owner created: " + email);
        assertThat(lines.get(1)).matches("Temporary password \\(shown once[^:]*\\): \\S{20}");
        assertThat(run.err()).isEmpty();

        // A second time: refused in plain words, with exit code 1, and no password printed.
        Run again = run(ownerEnv(), "create-owner", "--email", "other-" + email);
        assertThat(again.exitCode()).isEqualTo(1);
        assertThat(again.err().strip()).startsWith("error: This Local Server already has local users.")
                .endsWith("Nothing was created.");
        assertThat(again.out()).isEmpty();
    }

    @Test
    void theApiDoesNotRunAsTheSchemaOwner() throws Exception {
        Path keys = Files.createTempDirectory("smartvpn-local-entry-keys");
        try {
            Map<String, String> env = apiEnv(keys);
            env.put("SMARTVPN_DB_API_USER", TestDatabase.OWNER);
            env.put("SMARTVPN_DB_API_PASSWORD", "not-checked-by-the-test-database");
            Run run = run("Started LocalServerApplication", env);
            assertThat(run.exitCode()).isNotZero();
            assertThat(run.all()).contains("The API's database role is a superuser")
                    .contains("Run the migrate command and connect as the limited role it sets up.");
            assertThat(run.all()).doesNotContain("Started LocalServerApplication");
        } finally {
            Files.deleteIfExists(keys.resolve("mfa.key"));
            Files.deleteIfExists(keys);
        }
    }

    /** P2.1-12, P2.1-13: no identity key folder, an unsafe one, or a Cloud address without HTTPS, and the API stops. */
    @Test
    void theApiDoesNotStartWithoutASafeIdentityKeyOrWithPlainHttpToCloud() throws Exception {
        Path keys = Files.createTempDirectory("smartvpn-local-entry-keys");
        Path open = Files.createTempDirectory("smartvpn-local-entry-open");
        try {
            Map<String, String> env = apiEnv(keys);
            env.remove("SMARTVPN_KEY_DIR");
            Run missing = run("Started LocalServerApplication", env);
            assertThat(missing.exitCode()).isNotZero();
            assertThat(missing.all()).contains("Set SMARTVPN_KEY_DIR").doesNotContain("Started LocalServerApplication");

            java.nio.file.Files.setPosixFilePermissions(open,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x"));
            env.put("SMARTVPN_KEY_DIR", open.toString());
            Run unsafe = run("Started LocalServerApplication", env);
            assertThat(unsafe.exitCode()).isNotZero();
            assertThat(unsafe.all()).contains("must have mode 700").doesNotContain("Started LocalServerApplication");

            env.put("SMARTVPN_KEY_DIR", TestDatabase.identityKeyDir());
            env.put("SMARTVPN_CLOUD_URL", "http://cloud.example");
            Run plain = run("Started LocalServerApplication", env);
            assertThat(plain.exitCode()).isNotZero();
            assertThat(plain.all()).contains("The Cloud address must use HTTPS")
                    .doesNotContain("Started LocalServerApplication");
        } finally {
            Files.deleteIfExists(keys.resolve("mfa.key"));
            Files.deleteIfExists(keys);
            Files.deleteIfExists(open);
        }
    }

    /** Threat T-11: told to listen on every address, the API refuses to start unless that was allowed on purpose. */
    @Test
    void theApiDoesNotListenOnEveryAddressByMistake() throws Exception {
        Path keys = Files.createTempDirectory("smartvpn-local-entry-keys");
        try {
            Map<String, String> env = apiEnv(keys);
            env.put("SERVER_ADDRESS", "0.0.0.0");
            Run run = run("Started LocalServerApplication", env);
            assertThat(run.exitCode()).isNotZero();
            assertThat(run.all()).contains("The Local Server would listen on every network address")
                    .contains("Set SERVER_ADDRESS to this server's LAN address");
            assertThat(run.all()).doesNotContain("Started LocalServerApplication");
        } finally {
            Files.deleteIfExists(keys.resolve("mfa.key"));
            Files.deleteIfExists(keys);
        }
    }
}
