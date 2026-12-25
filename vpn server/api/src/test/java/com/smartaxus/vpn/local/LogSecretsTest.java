package com.smartaxus.vpn.local;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import com.smartaxus.vpn.local.auth.Base32;
import com.smartaxus.vpn.local.cloud.IdentityKey;
import com.smartaxus.vpn.local.operator.Provisioning;
import com.smartaxus.vpn.local.support.ConsoleSession;
import com.smartaxus.vpn.local.support.FakeCloud;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestDatabase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;

/**
 * Logs contain no passwords, one-time-code secrets or CSRF tokens.
 *
 * <p>The test captures everything the application and its libraries log, at far more detail than a
 * deployment uses (the application's own code and Spring's web and security layers at TRACE,
 * everything else at DEBUG), runs a whole story with successes and refusals, and then searches
 * every captured line, argument and stack trace for each secret that was in play.
 *
 * <p>One level is left out on purpose: Spring's JDBC layer at TRACE prints statement parameters.
 * Those are hashes and encrypted values, never the secrets themselves, but a password hash does not
 * belong in a log either. JDBC TRACE must stay off in any deployment; this is in the README.
 */
class LogSecretsTest extends IntegrationTest {

    private final ListAppender<ILoggingEvent> captured = new ListAppender<>();
    private final Map<Logger, Level> previous = new LinkedHashMap<>();
    private final ByteArrayPrintStream stdout = new ByteArrayPrintStream();
    private PrintStream realOut;

    @BeforeEach
    void capture() {
        captured.start();
        setLevel(Logger.ROOT_LOGGER_NAME, Level.DEBUG);
        setLevel("com.smartaxus", Level.TRACE);
        setLevel("org.springframework.web", Level.TRACE);
        setLevel("org.springframework.security", Level.TRACE);
        setLevel("org.springframework.jdbc", Level.DEBUG);
        ((Logger) LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME)).addAppender(captured);
        // Anything printed straight to the console counts too.
        realOut = System.out;
        System.setOut(stdout.stream);
    }

    @AfterEach
    void restore() {
        System.setOut(realOut);
        ((Logger) LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME)).detachAppender(captured);
        previous.forEach(Logger::setLevel);
    }

    @Test
    void noSecretReachesTheLogs() throws Exception {
        Map<String, String> secrets = new LinkedHashMap<>();

        // An operator creates the first owner, who goes through first sign-in.
        String email = uniqueEmail("logs");
        String temporary = Provisioning.temporaryPassword();
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.createFirstOwner(c, email, temporary, now());
        }
        secrets.put("temporary password", temporary);
        secrets.put("password", PASSWORD);
        secrets.put("a wrong password someone typed", "my-other-accounts-password-1");

        ConsoleSession s = browser();
        s.perform(postJson("/api/v1/auth/login", loginBody(email, "my-other-accounts-password-1", null)))
                .andExpect(status().isUnauthorized());
        // People type passwords into the email field.
        s.perform(postJson("/api/v1/auth/login", loginBody("my-other-accounts-password-1", temporary, null)))
                .andExpect(status().isUnauthorized());
        // Requests that cannot be read, with a password inside.
        String cut = toJson(loginBody(email, "my-other-accounts-password-1", null));
        s.perform(postJson("/api/v1/auth/login", cut.substring(0, cut.length() - 3)))
                .andExpect(status().isBadRequest());
        s.perform(postJson("/api/v1/auth/login", "{\"email\": \"" + email
                + "\", \"password\": [\"my-other-accounts-password-1\"]}")).andExpect(status().isBadRequest());
        s.perform(postJson("/api/v1/auth/login", Map.of("email", email, "password", "my-other-accounts-password-1",
                "remember", true))).andExpect(status().isBadRequest());

        s.perform(postJson("/api/v1/auth/login", loginBody(email, temporary, null))).andExpect(status().isOk());
        s.perform(postJson("/api/v1/auth/password", Map.of("currentPassword", temporary, "newPassword", PASSWORD)))
                .andExpect(status().isNoContent());
        String totp = body(s.perform(post("/api/v1/auth/mfa/setup")).andExpect(status().isOk()))
                .get("secret").asString();
        secrets.put("one-time-code secret", totp);
        byte[] totpSecret = Base32.decode(totp);
        s.perform(postJson("/api/v1/auth/mfa/confirm", Map.of("code", code(totpSecret)))).andExpect(status().isOk());
        secrets.put("CSRF token", s.cookie("XSRF-TOKEN"));
        s.perform(post("/api/v1/auth/logout")).andExpect(status().isNoContent());
        s.perform(get("/api/v1/auth/csrf")).andExpect(status().isNoContent()); // sign-out cleared the token
        clock.advance(Duration.ofSeconds(30));
        s.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD, code(totpSecret))))
                .andExpect(status().isOk());
        secrets.put("CSRF token after sign-in", s.cookie("XSRF-TOKEN"));
        // The session ID is not searched for: in this test harness it is a small counter ("42"), not the
        // long random value the real server issues, so a search for it would prove nothing.

        // The owner adds a local user and later resets their sign-in: both temporary passwords are
        // shown once to the owner and must appear nowhere else.
        JsonNode added = body(s.perform(postJson("/api/v1/local-users", Map.of("email", uniqueEmail("logs-user"),
                "role", "VIEWER"))).andExpect(status().isCreated()));
        secrets.put("a new local user's temporary password", added.get("temporaryPassword").asString());
        String addedId = added.get("user").get("id").asString();
        secrets.put("a reset local user's temporary password", body(s.perform(post("/api/v1/local-users/"
                + addedId + "/reset-sign-in")).andExpect(status().isOk())).get("temporaryPassword").asString());
        s.perform(get("/api/v1/local-users")).andExpect(status().isOk());

        // Registration with Cloud (D-SVPN-024): the server code, a wrong code, the proof, a signed status
        // request, and the identity private key itself must appear nowhere in the logs.
        FakeCloud cloud = FakeCloud.get();
        cloud.reset();
        secrets.put("a wrong server code", "ZZZZ-YYYY-XXXX");
        s.perform(postJson("/api/v1/registration", Map.of("code", "ZZZZ-YYYY-XXXX", "serverName", "logs-server")))
                .andExpect(status().isBadRequest());
        secrets.put("server code", FakeCloud.CODE);
        secrets.put("server code without dashes", FakeCloud.CODE.replace("-", ""));
        s.perform(postJson("/api/v1/registration", Map.of("code", FakeCloud.CODE, "serverName", "logs-server")))
                .andExpect(status().isCreated());
        secrets.put("registration proof", cloud.lastProof);
        s.perform(post("/api/v1/registration/check")).andExpect(status().isOk());
        secrets.put("server token", cloud.lastToken);
        secrets.put("server token signature", cloud.lastToken.substring(cloud.lastToken.lastIndexOf('.') + 1));
        cloud.down = true;
        s.perform(post("/api/v1/registration/check")).andExpect(status().isOk());
        cloud.down = false;
        String pem = Files.readString(Path.of(TestDatabase.identityKeyDir(), IdentityKey.PRIVATE_FILE));
        secrets.put("identity private key", pem.lines().filter(l -> !l.startsWith("-----")).findFirst().orElseThrow());
        s.perform(get("/api/v1/audit-events")).andExpect(status().isOk());

        // The capture worked: it saw the requests and the database statements.
        List<String> lines = lines();
        assertThat(lines).hasSizeGreaterThan(100);
        assertThat(lines).anyMatch(l -> l.contains("/api/v1/auth/login"));
        assertThat(lines).anyMatch(l -> l.contains("/api/v1/local-users"));
        assertThat(lines).anyMatch(l -> l.contains("INSERT INTO audit_events"));
        // And the search would find a secret if one were logged.
        assertThat(leaks(List.of("the password was " + PASSWORD), secrets)).containsExactly("password");

        secrets.values().forEach(v -> assertThat(v).as("a secret to search for").isNotNull().hasSizeGreaterThan(11));
        assertThat(leaks(lines, secrets)).as("secrets found in the logs").isEmpty();
        // Spring Boot must not have made a default user with a generated password.
        assertThat(lines).noneMatch(l -> l.toLowerCase().contains("generated security password"));
    }

    private List<String> leaks(List<String> lines, Map<String, String> secrets) {
        List<String> found = new ArrayList<>();
        secrets.forEach((name, value) -> {
            if (lines.stream().anyMatch(l -> l.contains(value))) {
                found.add(name);
            }
        });
        return found;
    }

    /** Every captured event as text: message, raw arguments, stack trace, context values, console output. */
    private List<String> lines() {
        List<String> lines = new ArrayList<>();
        for (ILoggingEvent e : List.copyOf(captured.list)) {
            lines.add(e.getLoggerName() + " " + e.getFormattedMessage());
            if (e.getArgumentArray() != null) {
                lines.add(Arrays.toString(e.getArgumentArray()));
            }
            if (e.getThrowableProxy() != null) {
                lines.add(ThrowableProxyUtil.asString(e.getThrowableProxy()));
            }
            if (e.getMDCPropertyMap() != null && !e.getMDCPropertyMap().isEmpty()) {
                lines.add(e.getMDCPropertyMap().toString());
            }
        }
        lines.addAll(Arrays.asList(stdout.text().split("\n")));
        return lines;
    }

    private void setLevel(String name, Level level) {
        Logger logger = (Logger) LoggerFactory.getLogger(name);
        previous.put(logger, logger.getLevel());
        logger.setLevel(level);
    }

    private static final class ByteArrayPrintStream {

        private final java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        private final PrintStream stream = new PrintStream(bytes, true, StandardCharsets.UTF_8);

        String text() {
            return bytes.toString(StandardCharsets.UTF_8);
        }
    }
}
