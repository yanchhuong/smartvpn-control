package com.smartaxus.vpn.cloud.support;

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

import com.smartaxus.vpn.cloud.auth.Base32;
import com.smartaxus.vpn.cloud.auth.Totp;
import com.smartaxus.vpn.cloud.operator.Provisioning;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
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
 * security filter in place. Tests go through HTTP requests, as the console and devices do.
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
        registry.add("smartvpn.security.mfa-key-file", TestDatabase::mfaKeyFile);
        registry.add("smartvpn.signing.root-public-key", () -> TestSigning.get().rootPublicKey());
        registry.add("smartvpn.signing.key-file", () -> TestSigning.get().keyFile().toString());
        registry.add("smartvpn.signing.key-set-file", () -> TestSigning.get().keySetFile().toString());
        registry.add("smartvpn.signing.snapshot-key-file", () -> TestSigning.get().snapshotKeyFile().toString());
    }

    @BeforeEach
    void setUpMockMvc() {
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

    // ---- Tenants and console users -------------------------------------------------------------

    /** A new tenant whose first user, an owner, has finished first sign-in. */
    protected TestAdmin newTenant(String name) throws Exception {
        String email = uniqueEmail("admin");
        String temporary = Provisioning.temporaryPassword();
        Provisioning.Created created;
        try (Connection c = TestDatabase.ownerConnection()) {
            created = Provisioning.createTenant(c, name, email, temporary, now());
        }
        return finishSetup(created.tenantId(), created.adminId(), email, temporary);
    }

    /** Another console user in an existing tenant, with role OWNER, ADMIN, AUDITOR or VIEWER, after first sign-in. */
    protected TestAdmin newUser(TestAdmin sameTenantAs, String role) throws Exception {
        String email = uniqueEmail(role.toLowerCase());
        String temporary = Provisioning.temporaryPassword();
        UUID id;
        try (Connection c = TestDatabase.ownerConnection()) {
            id = Provisioning.createAdmin(c, sameTenantAs.tenantId(), email, temporary, role, now());
        }
        return finishSetup(sameTenantAs.tenantId(), id, email, temporary);
    }

    /** A provisioned user who has not signed in yet: returns the temporary password. */
    protected String[] newUnfinishedTenant(String name) throws Exception {
        String email = uniqueEmail("fresh");
        String temporary = Provisioning.temporaryPassword();
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.createTenant(c, name, email, temporary, now());
        }
        return new String[] {email, temporary};
    }

    protected TestAdmin finishSetup(UUID tenantId, UUID userId, String email, String temporary) throws Exception {
        ConsoleSession session = browser();
        session.perform(postJson("/api/v1/auth/login", Map.of("email", email, "password", temporary)))
                .andExpect(status().isOk());
        session.perform(postJson("/api/v1/auth/password",
                Map.of("currentPassword", temporary, "newPassword", PASSWORD))).andExpect(status().isNoContent());
        byte[] secret = Base32.decode(body(session.perform(post("/api/v1/auth/mfa/setup"))
                .andExpect(status().isOk())).get("secret").asString());
        session.perform(postJson("/api/v1/auth/mfa/confirm", Map.of("code", code(secret))))
                .andExpect(status().isOk());
        return new TestAdmin(tenantId, userId, email, PASSWORD, secret, session);
    }

    /** A new browser from a fresh address, with a CSRF token. */
    protected ConsoleSession browser() throws Exception {
        ConsoleSession session = new ConsoleSession(mvc, TestDevice.randomAddress());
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

    // ---- Enrollment codes and devices ----------------------------------------------------------

    /** Creates an enrollment code as {@code admin} and returns it as shown (XXXX-XXXX-XXXX). */
    protected String newCode(TestAdmin admin) throws Exception {
        return body(admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of()))
                .andExpect(status().isCreated())).get("code").asString();
    }

    protected ResultActions enroll(TestDevice device, Map<String, Object> body) throws Exception {
        return mvc.perform(postJson("/api/device/v1/enroll", body).with(r -> {
            r.setRemoteAddr(device.address);
            return r;
        }));
    }

    /** A device enrolled in {@code admin}'s tenant, still pending. */
    protected TestDevice enrolled(TestAdmin admin, String name) throws Exception {
        TestDevice device = new TestDevice(name);
        JsonNode answer = body(enroll(device, device.enrollBody(newCode(admin), now()))
                .andExpect(status().isCreated()));
        device.deviceId = UUID.fromString(answer.get("deviceId").asString());
        return device;
    }

    /** A device enrolled and approved in {@code admin}'s tenant. */
    protected TestDevice approved(TestAdmin admin, String name) throws Exception {
        TestDevice device = enrolled(admin, name);
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve"))
                .andExpect(status().isOk());
        return device;
    }

    /** A request from a device, with a fresh signed token for exactly this method and path. */
    protected ResultActions deviceGet(TestDevice device, String path) throws Exception {
        return deviceGet(device, path, device.token("GET", path, now()));
    }

    protected ResultActions deviceGet(TestDevice device, String path, String token) throws Exception {
        return mvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token).with(r -> {
            r.setRemoteAddr(device.address);
            return r;
        }));
    }

    /** A device's configuration, fetched and checked as the device checks it: its signed payload. */
    protected JsonNode config(TestDevice device) throws Exception {
        String answer = deviceGet(device, "/api/device/v1/config").andExpect(status().isOk()).andReturn()
                .getResponse().getContentAsString();
        return TestSigning.verifiedConfig(answer);
    }

    /** A PUT from a device, signed for exactly this method and path. */
    protected ResultActions devicePut(TestDevice device, String path, Object body) throws Exception {
        String token = device.token("PUT", path, now());
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put(path)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body instanceof String s ? s : json.writeValueAsString(body))
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token).with(r -> {
                    r.setRemoteAddr(device.address);
                    return r;
                }));
    }
}
