package com.smartaxus.vpn.local.support;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.Connection;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.local.auth.Base32;
import com.smartaxus.vpn.local.auth.Totp;
import com.smartaxus.vpn.local.operator.Provisioning;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The whole application against a real PostgreSQL, connected as the limited role, with every
 * security filter in place. Tests go through HTTP requests, as the dashboard does. Each test starts
 * on a newly installed Local Server: no local users ({@link TestDatabase#reset}).
 */
@SpringBootTest
@Import(TestClockConfig.class)
public abstract class IntegrationTest {

    public static final String PASSWORD = "correct horse battery staple";

    @Autowired
    protected WebApplicationContext context;

    @Autowired
    protected JsonMapper json;

    @Autowired
    protected MutableClock clock;

    protected MockMvc mvc;

    /** Queries as the schema owner: to look at what the API stored, or to set up a state. */
    protected final JdbcClient owner = TestDatabase.owner();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", TestDatabase::jdbcUrl);
        registry.add("spring.datasource.username", () -> TestDatabase.API_ROLE);
        registry.add("spring.datasource.password", TestDatabase::apiPassword);
        registry.add("smartvpn.local.security.mfa-key-file", TestDatabase::mfaKeyFile);
        registry.add("smartvpn.local.cloud.url", () -> FakeCloud.get().url());
        registry.add("smartvpn.local.cloud.key-dir", TestDatabase::identityKeyDir);
        // The stand-in's own root signs its key set, as Cloud's development root does (TrustRoots).
        registry.add("smartvpn.local.cloud.dev-root-public-key", () -> FakeCloud.get().rootPublicKey());
        // Tests ask Cloud when they choose to (the "check now" endpoint), never on a timer.
        registry.add("smartvpn.local.cloud.status-interval", () -> "1h");
    }

    @BeforeEach
    void setUpMockMvc() {
        TestDatabase.reset();
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    // ---- JSON ----------------------------------------------------------------------------------

    protected Instant now() {
        return clock.instant();
    }

    protected String toJson(Object value) {
        return json.writeValueAsString(value);
    }

    protected JsonNode body(ResultActions actions) throws Exception {
        return json.readTree(actions.andReturn().getResponse().getContentAsString());
    }

    protected static MockHttpServletRequestBuilder postJson(String path, Object body) {
        return post(path).contentType(MediaType.APPLICATION_JSON)
                .content(body instanceof String s ? s : JsonMapper.builder().build().writeValueAsString(body));
    }

    protected static String uniqueEmail(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
    }

    // ---- Local users ---------------------------------------------------------------------------

    /** A new owner who has finished first sign-in. */
    protected TestAdmin newOwner() throws Exception {
        return newUser("OWNER");
    }

    /** A new local user with role OWNER, ADMIN, AUDITOR or VIEWER, made by an operator, after first sign-in. */
    protected TestAdmin newUser(String role) throws Exception {
        String email = uniqueEmail(role.toLowerCase());
        String temporary = Provisioning.temporaryPassword();
        UUID id;
        try (Connection c = TestDatabase.ownerConnection()) {
            id = Provisioning.createUser(c, email, temporary, role, now());
        }
        return finishSetup(id, email, temporary);
    }

    /** An owner who has not signed in yet: returns the email and the temporary password. */
    protected String[] newUnfinishedOwner() throws Exception {
        String email = uniqueEmail("fresh");
        String temporary = Provisioning.temporaryPassword();
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.createUser(c, email, temporary, "OWNER", now());
        }
        return new String[] {email, temporary};
    }

    protected TestAdmin finishSetup(UUID userId, String email, String temporary) throws Exception {
        ConsoleSession session = browser();
        session.perform(postJson("/api/v1/auth/login", Map.of("email", email, "password", temporary)))
                .andExpect(status().isOk());
        session.perform(postJson("/api/v1/auth/password",
                Map.of("currentPassword", temporary, "newPassword", PASSWORD))).andExpect(status().isNoContent());
        byte[] secret = Base32.decode(body(session.perform(post("/api/v1/auth/mfa/setup"))
                .andExpect(status().isOk())).get("secret").asString());
        session.perform(postJson("/api/v1/auth/mfa/confirm", Map.of("code", code(secret))))
                .andExpect(status().isOk());
        return new TestAdmin(userId, email, PASSWORD, secret, session);
    }

    /** A new browser from a fresh address, with a CSRF token. */
    protected ConsoleSession browser() throws Exception {
        ConsoleSession session = new ConsoleSession(mvc, ConsoleSession.randomAddress());
        session.perform(get("/api/v1/auth/csrf")).andExpect(status().isNoContent());
        assertThat(session.cookie("XSRF-TOKEN")).isNotBlank();
        return session;
    }

    /** Signs in from a new browser. Moves the clock one step on, because a one-time code works once. */
    protected ConsoleSession signIn(TestAdmin admin) throws Exception {
        clock.advance(Duration.ofSeconds(Totp.STEP_SECONDS));
        ConsoleSession session = browser();
        session.perform(postJson("/api/v1/auth/login", loginBody(admin.email(), admin.password(),
                code(admin.mfaSecret())))).andExpect(status().isOk());
        return session;
    }

    protected static Map<String, Object> loginBody(String email, String password, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        if (code != null) {
            body.put("code", code);
        }
        return body;
    }

    /** The one-time code an authenticator app shows now. */
    protected String code(byte[] secret) {
        return Totp.code(secret, Totp.step(now()));
    }
}
