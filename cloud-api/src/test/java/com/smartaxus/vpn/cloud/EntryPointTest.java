package com.smartaxus.vpn.cloud;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import com.smartaxus.vpn.cloud.support.TestDatabase;
import com.smartaxus.vpn.cloud.support.TestSigning;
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
                .toString(), "-cp", classPath, CloudApiApplication.class.getName()));
        command.addAll(List.of(args));
        ProcessBuilder builder = new ProcessBuilder(command);
        // Only the settings given here: nothing from the machine the tests run on.
        builder.environment().keySet().removeIf(name -> name.startsWith("SMARTVPN_") || name.startsWith("SERVER_")
                || name.startsWith("SPRING_") || name.startsWith("MANAGEMENT_") || name.startsWith("LOGGING_"));
        builder.environment().putAll(env);
        Path dir = Files.createTempDirectory("smartvpn-entry");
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
        assertThat(help.out()).contains("migrate").contains("create-tenant");
    }

    @Test
    void createTenantPrintsTheTemporaryPasswordOnceAndNothingElse() throws Exception {
        String email = "entry-" + TestDatabase.randomHex(6) + "@example.test";
        Run run = run(ownerEnv(), "create-tenant", "--name", "Entry point", "--admin-email", email);
        assertThat(run.exitCode()).as(run.err()).isZero();
        List<String> lines = run.out().lines().toList();
        assertThat(lines).hasSize(3);
        assertThat(lines.get(0)).startsWith("Tenant created: ");
        assertThat(lines.get(1)).isEqualTo("Owner: " + email);
        assertThat(lines.get(2)).matches("Temporary password \\(shown once[^:]*\\): \\S{20}");
        assertThat(run.err()).isEmpty();

        // The same email again: refused in plain words, with exit code 1, and no password printed.
        Run again = run(ownerEnv(), "create-tenant", "--name", "Entry point 2", "--admin-email", email);
        assertThat(again.exitCode()).isEqualTo(1);
        assertThat(again.err().strip()).isEqualTo(
                "error: A console user with this email already exists. Nothing was created.");
        assertThat(again.out()).isEmpty();
    }

    @Test
    void theApiDoesNotRunAsTheSchemaOwner() throws Exception {
        Path keys = Files.createTempDirectory("smartvpn-entry-keys");
        try {
            Run run = run("Started CloudApiApplication", Map.of("SMARTVPN_DB_URL", TestDatabase.jdbcUrl(),
                    "SMARTVPN_DB_API_USER",
                    TestDatabase.OWNER, "SMARTVPN_DB_API_PASSWORD", "not-checked-by-the-test-database",
                    "SERVER_PORT", "0", "SERVER_ADDRESS", "127.0.0.1", "SMARTVPN_MFA_KEY_FILE",
                    keys.resolve("mfa.key").toString(),
                    // Valid signing settings, so the database role is the only reason to refuse.
                    "SMARTVPN_SIGNING_ROOT_PUBLIC_KEY", TestSigning.get().rootPublicKey(),
                    "SMARTVPN_SIGNING_KEY_FILE", TestSigning.get().keyFile().toString(),
                    "SMARTVPN_SIGNING_KEY_SET_FILE", TestSigning.get().keySetFile().toString()));
            assertThat(run.exitCode()).isNotZero();
            assertThat(run.all()).contains("The API's database role is a superuser")
                    .contains("Run the migrate command and connect as the limited role it sets up.");
            assertThat(run.all()).doesNotContain("Started CloudApiApplication");
        } finally {
            Files.deleteIfExists(keys.resolve("mfa.key"));
            Files.deleteIfExists(keys);
        }
    }
}
