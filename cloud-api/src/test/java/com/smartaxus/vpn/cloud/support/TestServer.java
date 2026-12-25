package com.smartaxus.vpn.cloud.support;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.smartaxus.vpn.cloud.device.DeviceKeys;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodes;
import com.smartaxus.vpn.cloud.server.ServerRegistrationService;
import com.smartaxus.vpn.cloud.server.ServerTokenVerifier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A Local Server, as the Cloud sees one (D-SVPN-024): it makes its own identity key, keeps the
 * private half, and sends only the public key and signatures.
 */
public final class TestServer {

    public static final String AUDIENCE = "smartvpn-server-api";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    public final String name;
    public final KeyPair identity;
    public final String address = TestDevice.randomAddress();
    private final byte[] identityPublicKey;
    public UUID serverId;

    public TestServer(String name) {
        this(name, TestDevice.newKeyPair("Ed25519"));
    }

    /** A server with a given key pair, to test a key that is already in use. */
    public TestServer(String name, KeyPair identity) {
        this.name = name;
        this.identity = identity;
        byte[] encoded = identity.getPublic().getEncoded();
        this.identityPublicKey = Arrays.copyOfRange(encoded, encoded.length - DeviceKeys.KEY_BYTES, encoded.length);
    }

    public String identityPublicKey() {
        return DeviceKeys.encode(identityPublicKey);
    }

    public String keyId() {
        return DeviceKeys.keyId(identityPublicKey);
    }

    /** A correct registration request body for {@code code} at {@code now}. */
    public Map<String, Object> registerBody(String code, Instant now) {
        String timestamp = now.toString();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("serverName", name);
        body.put("identityPublicKey", identityPublicKey());
        body.put("timestamp", timestamp);
        body.put("proof", TestDevice.sign(ServerRegistrationService.proofMessage(EnrollmentCodes.normalize(code),
                identityPublicKey(), name, timestamp), identity));
        return body;
    }

    /** A valid token for one request. */
    public String token(String method, String path, Instant now) {
        return token(claims(method, path, now).build());
    }

    public JWTClaimsSet.Builder claims(String method, String path, Instant now) {
        return new JWTClaimsSet.Builder()
                .subject(keyId())
                .audience(AUDIENCE)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(2))))
                .jwtID(UUID.randomUUID().toString())
                .claim("htm", method)
                .claim("htu", path);
    }

    public String token(JWTClaimsSet claims) {
        return TestDevice.token(claims, identity, keyId(), ServerTokenVerifier.TOKEN_TYPE, "EdDSA");
    }

    // ---- Requests ------------------------------------------------------------------------------

    /** Creates a server code as {@code admin} and returns it as shown (XXXX-XXXX-XXXX). */
    public static String newServerCode(TestAdmin admin) throws Exception {
        String answer = admin.session().perform(post("/api/v1/enrollment-codes")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"kind\":\"SERVER\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return JSON.readTree(answer).get("code").asString();
    }

    public ResultActions register(MockMvc mvc, Map<String, Object> body) throws Exception {
        return mvc.perform(post("/api/server/v1/register").contentType(MediaType.APPLICATION_JSON)
                .content(JSON.writeValueAsString(body)).with(r -> {
                    r.setRemoteAddr(address);
                    return r;
                }));
    }

    /** A request from this server, with a fresh signed token for exactly this method and path. */
    public ResultActions signedGet(MockMvc mvc, String path, Instant now) throws Exception {
        return signedGet(mvc, path, token("GET", path, now));
    }

    public ResultActions signedGet(MockMvc mvc, String path, String token) throws Exception {
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(path)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token).with(r -> {
                    r.setRemoteAddr(address);
                    return r;
                }));
    }

    /** A server registered in {@code admin}'s tenant, still pending. */
    public static TestServer registered(MockMvc mvc, TestAdmin admin, String name, Instant now) throws Exception {
        TestServer server = new TestServer(name);
        String answer = server.register(mvc, server.registerBody(newServerCode(admin), now))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        JsonNode node = JSON.readTree(answer);
        server.serverId = UUID.fromString(node.get("serverId").asString());
        return server;
    }

    /** A server registered and approved in {@code admin}'s tenant. */
    public static TestServer approved(MockMvc mvc, TestAdmin admin, String name, Instant now) throws Exception {
        TestServer server = registered(mvc, admin, name, now);
        admin.session().perform(post("/api/v1/servers/" + server.serverId + "/approve")).andExpect(status().isOk());
        return server;
    }

    /** The console's view of one server, as {@code admin} sees it. */
    public static JsonNode view(TestAdmin admin, UUID serverId) throws Exception {
        return JSON.readTree(admin.session().perform(get("/api/v1/servers/" + serverId))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }
}
