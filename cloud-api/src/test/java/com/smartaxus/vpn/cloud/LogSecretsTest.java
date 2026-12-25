package com.smartaxus.vpn.cloud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import com.smartaxus.vpn.cloud.auth.Base32;
import com.smartaxus.vpn.cloud.operator.Provisioning;
import com.smartaxus.vpn.cloud.support.ConsoleSession;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestDatabase;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;

/**
 * S3-08: logs contain no enrollment codes, tokens or passwords.
 *
 * <p>The test captures everything the application and its libraries log, at far more detail than a
 * deployment uses (the application's own code and Spring's web and security layers at TRACE,
 * everything else at DEBUG), runs a whole story with successes and refusals, and then searches
 * every captured line, argument and stack trace for each secret that was in play.
 *
 * <p>One level is left out on purpose: Spring's JDBC layer at TRACE prints statement parameters.
 * Those are hashes and encrypted values, never the secrets themselves, but a password hash does not
 * belong in a log either. JDBC TRACE must stay off in any deployment; this is in the deployment notes.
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

        // An operator creates a tenant; its administrator goes through first sign-in.
        String email = uniqueEmail("logs");
        String temporary = Provisioning.temporaryPassword();
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.createTenant(c, "Logs", email, temporary, now());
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

        // Enrollment codes: one used, one refused, one sent in requests that cannot be read.
        JsonNode created = body(s.perform(postJson("/api/v1/enrollment-codes", Map.of("label", "log test")))
                .andExpect(status().isCreated()));
        String code = created.get("code").asString();
        secrets.put("enrollment code", code);
        secrets.put("enrollment code without dashes", code.replace("-", ""));
        String spare = body(s.perform(postJson("/api/v1/enrollment-codes", Map.of()))).get("code").asString();
        secrets.put("second enrollment code", spare);
        secrets.put("second enrollment code without dashes", spare.replace("-", ""));

        TestDevice device = new TestDevice("log-device");
        // A client that wrongly sends a private key: refused, and the value must not be logged.
        Map<String, Object> leaky = device.enrollBody(spare, now());
        String privateKey = "cHJpdmF0ZS1rZXktdGhhdC1tdXN0LW5ldmVyLWJlLWxvZ2dlZA==";
        leaky.put("privateKey", privateKey);
        secrets.put("a private key sent by mistake", privateKey);
        enroll(device, leaky).andExpect(status().isBadRequest());
        // A body cut off in the middle, a field of the wrong type, and a wrong proof.
        String cut = toJson(device.enrollBody(spare, now()));
        enroll(device, Map.of()).andExpect(status().isBadRequest());
        mvc.perform(postJson("/api/device/v1/enroll", cut.substring(0, cut.length() - 20)))
                .andExpect(status().isBadRequest());
        mvc.perform(postJson("/api/device/v1/enroll", "{\"code\": [\"" + spare + "\"]}"))
                .andExpect(status().isBadRequest());
        Map<String, Object> wrongProof = device.enrollBody(spare, now());
        wrongProof.put("proof", new TestDevice("other").enrollBody(spare, now()).get("proof"));
        enroll(device, wrongProof).andExpect(status().isBadRequest());

        Map<String, Object> good = device.enrollBody(code, now());
        secrets.put("enrollment proof", (String) good.get("proof"));
        device.deviceId = UUID.fromString(body(enroll(device, good).andExpect(status().isCreated()))
                .get("deviceId").asString());
        enroll(new TestDevice("second-use"), new TestDevice("second-use").enrollBody(code, now()))
                .andExpect(status().isForbidden());

        // Approval, signed device requests (accepted, replayed, forged), revocation.
        s.perform(post("/api/v1/devices/" + device.deviceId + "/approve")).andExpect(status().isOk());
        String token = device.token("GET", "/api/device/v1/config", now());
        secrets.put("device token", token);
        secrets.put("device token signature", token.substring(token.lastIndexOf('.') + 1));
        deviceGet(device, "/api/device/v1/config", token).andExpect(status().isOk());
        deviceGet(device, "/api/device/v1/config", token).andExpect(status().isUnauthorized());
        String forged = TestDevice.token(device.claims("GET", "/api/device/v1/config", now()).build(),
                TestDevice.newKeyPair("Ed25519"), device.keyId(), "svpn-device+jwt", "EdDSA");
        secrets.put("forged device token signature", forged.substring(forged.lastIndexOf('.') + 1));
        deviceGet(device, "/api/device/v1/config", forged).andExpect(status().isUnauthorized());
        s.perform(post("/api/v1/devices/" + device.deviceId + "/revoke")).andExpect(status().isOk());
        deviceGet(device, "/api/device/v1/config").andExpect(status().isUnauthorized());
        s.perform(get("/api/v1/audit-events")).andExpect(status().isOk());

        // An owner adds a console user and later resets their sign-in: both temporary passwords are
        // shown once to the owner and must appear nowhere else (D-SVPN-020).
        JsonNode added = body(s.perform(postJson("/api/v1/console-users", Map.of("email", uniqueEmail("logs-user"),
                "role", "VIEWER"))).andExpect(status().isCreated()));
        secrets.put("a new console user's temporary password", added.get("temporaryPassword").asString());
        String addedId = added.get("user").get("id").asString();
        secrets.put("a reset console user's temporary password", body(s.perform(post("/api/v1/console-users/"
                + addedId + "/reset-sign-in")).andExpect(status().isOk())).get("temporaryPassword").asString());
        s.perform(get("/api/v1/console-users")).andExpect(status().isOk());

        // A Local Server (D-SVPN-024): its server code, a refused attempt, its proof and its tokens.
        String serverCode = body(s.perform(postJson("/api/v1/enrollment-codes", Map.of("kind", "SERVER")))
                .andExpect(status().isCreated())).get("code").asString();
        secrets.put("server code", serverCode);
        secrets.put("server code without dashes", serverCode.replace("-", ""));
        TestServer server = new TestServer("log-server");
        Map<String, Object> wrongServerProof = server.registerBody(serverCode, now());
        wrongServerProof.put("proof", new TestServer("other").registerBody(serverCode, now()).get("proof"));
        server.register(mvc, wrongServerProof).andExpect(status().isBadRequest());
        Map<String, Object> goodServer = server.registerBody(serverCode, now());
        secrets.put("server registration proof", (String) goodServer.get("proof"));
        server.serverId = UUID.fromString(body(server.register(mvc, goodServer).andExpect(status().isCreated()))
                .get("serverId").asString());
        s.perform(post("/api/v1/servers/" + server.serverId + "/approve")).andExpect(status().isOk());
        String serverToken = server.token("GET", "/api/server/v1/status", now());
        secrets.put("server token", serverToken);
        secrets.put("server token signature", serverToken.substring(serverToken.lastIndexOf('.') + 1));
        server.signedGet(mvc, "/api/server/v1/status", serverToken).andExpect(status().isOk());
        server.signedGet(mvc, "/api/server/v1/status", serverToken).andExpect(status().isUnauthorized());
        // Its device list (slice 2.2): the tokens of the three calls.
        for (String path : List.of("/api/server/v1/snapshot", "/api/server/v1/snapshot/since/1",
                "/api/server/v1/snapshot/1/pages/1")) {
            String snapshotToken = server.token("GET", path, now());
            secrets.put("server token for " + path, snapshotToken.substring(snapshotToken.lastIndexOf('.') + 1));
            server.signedGet(mvc, path, snapshotToken);
        }
        s.perform(post("/api/v1/servers/" + server.serverId + "/revoke")).andExpect(status().isOk());

        // The capture worked: it saw the requests and the database statements.
        List<String> lines = lines();
        assertThat(lines).hasSizeGreaterThan(200);
        assertThat(lines).anyMatch(l -> l.contains("/api/v1/auth/login"));
        assertThat(lines).anyMatch(l -> l.contains("/api/device/v1/enroll"));
        assertThat(lines).anyMatch(l -> l.contains("INSERT INTO audit_events"));
        // And the search would find a secret if one were logged.
        assertThat(leaks(List.of("the code was " + code), secrets)).containsExactly("enrollment code");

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
