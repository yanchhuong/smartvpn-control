package com.smartaxus.vpn.cloud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import tools.jackson.databind.JsonNode;

/**
 * The application behind its real web server, called over real HTTP. The other tests call the same
 * filters and handlers in-process; this one checks what only the server itself produces: cookie
 * attributes, response headers, body-size limits on the wire, and the request path a device signs.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RealServerTest extends IntegrationTest {

    @Value("${local.server.port}")
    private int port;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @Test
    void cookiesAndHeadersAreSetForABrowser() throws Exception {
        HttpResponse<String> health = send(request("/actuator/health").GET());
        assertThat(health.statusCode()).isEqualTo(200);
        // Up or down only: no component names, versions, disk or database details.
        JsonNode healthBody = json.readTree(health.body());
        assertThat(healthBody.get("status").asString()).isEqualTo("UP");
        assertThat(healthBody.has("components")).isFalse();
        assertThat(healthBody.has("details")).isFalse();
        assertThat(health.body()).doesNotContainIgnoringCase("postgres").doesNotContain("diskSpace");
        assertThat(health.headers().firstValue("X-Content-Type-Options")).contains("nosniff");
        assertThat(health.headers().firstValue("X-Frame-Options")).contains("DENY");
        assertThat(health.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        assertThat(health.headers().firstValue("Server")).isEmpty();

        // The CSRF cookie: readable by the console's script, never sent across sites, HTTPS only.
        HttpResponse<String> csrf = send(request("/api/v1/auth/csrf").GET());
        assertThat(csrf.statusCode()).isEqualTo(204);
        String xsrfCookie = setCookie(csrf, "XSRF-TOKEN");
        assertThat(xsrfCookie).contains("SameSite=Strict").contains("Secure").contains("Path=/")
                .doesNotContainIgnoringCase("HttpOnly");
        String xsrf = value(xsrfCookie);

        // Sign-in with the temporary password of a new tenant.
        String[] fresh = newUnfinishedTenant("Real server");
        String loginBody = toJson(Map.of("email", fresh[0], "password", fresh[1]));
        // Without the CSRF header it is refused.
        HttpResponse<String> noCsrf = send(request("/api/v1/auth/login").header("Cookie", "XSRF-TOKEN=" + xsrf)
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(loginBody)));
        assertThat(noCsrf.statusCode()).isEqualTo(403);
        assertThat(noCsrf.body()).contains("csrf_invalid");

        HttpResponse<String> login = send(request("/api/v1/auth/login").header("Cookie", "XSRF-TOKEN=" + xsrf)
                .header("X-XSRF-TOKEN", xsrf).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(loginBody)));
        assertThat(login.statusCode()).isEqualTo(200);
        assertThat(login.body()).doesNotContain(fresh[1]).doesNotContain("passwordHash");
        // The session cookie: not readable by scripts, HTTPS only, never sent across sites.
        String sessionCookie = setCookie(login, "SMARTVPN_SESSION");
        assertThat(sessionCookie).contains("HttpOnly").contains("Secure").contains("SameSite=Strict");
        assertThat(value(sessionCookie)).hasSizeGreaterThanOrEqualTo(32);
        assertThat(login.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        // A new CSRF token came with the sign-in.
        String rotated = value(setCookie(login, "XSRF-TOKEN"));
        assertThat(rotated).isNotEqualTo(xsrf);

        String cookies = "SMARTVPN_SESSION=" + value(sessionCookie) + "; XSRF-TOKEN=" + rotated;
        HttpResponse<String> me = send(request("/api/v1/auth/me").header("Cookie", cookies).GET());
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(me.body()).contains(fresh[0]).contains("\"setupRequired\":[\"password\",\"mfa\"]");
        assertThat(send(request("/api/v1/auth/me").GET()).statusCode()).isEqualTo(401);

        // Sign-out removes the session.
        HttpResponse<String> logout = send(request("/api/v1/auth/logout").header("Cookie", cookies)
                .header("X-XSRF-TOKEN", rotated).POST(HttpRequest.BodyPublishers.noBody()));
        assertThat(logout.statusCode()).isEqualTo(204);
        assertThat(send(request("/api/v1/auth/me").header("Cookie", cookies).GET()).statusCode()).isEqualTo(401);
    }

    @Test
    void errorsAreJsonWithoutInternals() throws Exception {
        for (String path : List.of("/", "/nothing-here", "/api/v1/nothing-here", "/api/device/v1/nothing-here",
                "/actuator/env", "/actuator/beans", "/error")) {
            HttpResponse<String> answer = send(request(path).GET());
            assertThat(answer.statusCode()).as(path).isIn(401, 404, 500);
            assertThat(answer.body()).as(path).doesNotContain("Whitelabel").doesNotContain("Exception")
                    .doesNotContain("at com.").doesNotContain("at org.").doesNotContain("trace");
        }
        HttpResponse<String> garbage = send(request("/api/device/v1/enroll").header("Content-Type",
                "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"code\": ")));
        assertThat(garbage.statusCode()).isEqualTo(400);
        assertThat(garbage.body()).isEqualTo("{\"error\":\"bad_request\",\"message\":\"The request could not be read.\"}");
        HttpResponse<String> notJson = send(request("/api/device/v1/enroll").header("Content-Type", "text/plain")
                .POST(HttpRequest.BodyPublishers.ofString("code=ABCD")));
        assertThat(notJson.statusCode()).isEqualTo(415);
    }

    @Test
    void oversizedBodiesAreRefusedOnTheWire() throws Exception {
        byte[] big = ("{\"code\":\"" + "A".repeat(200_000) + "\"}").getBytes(StandardCharsets.UTF_8);
        // With a declared length: refused before the body is read.
        HttpResponse<String> declared = send(request("/api/device/v1/enroll").header("Content-Type",
                "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(big)));
        assertThat(declared.statusCode()).isEqualTo(413);
        // Streamed without a length: reading stops at the limit.
        HttpResponse<String> streamed = send(request("/api/device/v1/enroll").header("Content-Type",
                "application/json").POST(HttpRequest.BodyPublishers.ofInputStream(
                        () -> new ByteArrayInputStream(big))));
        assertThat(streamed.statusCode()).isEqualTo(400);
        // The server is still well.
        assertThat(send(request("/actuator/health").GET()).statusCode()).isEqualTo(200);
    }

    @Test
    void aDeviceEnrollsAndSignsRequestsOverHttp() throws Exception {
        TestAdmin admin = newTenant("Real devices");
        TestDevice device = new TestDevice("over-http");
        HttpResponse<String> enrolled = send(request("/api/device/v1/enroll").header("Content-Type",
                "application/json").POST(HttpRequest.BodyPublishers.ofString(
                        toJson(device.enrollBody(newCode(admin), now())))));
        assertThat(enrolled.statusCode()).isEqualTo(201);
        JsonNode answer = json.readTree(enrolled.body());
        assertThat(answer.get("status").asString()).isEqualTo("PENDING");
        device.deviceId = UUID.fromString(answer.get("deviceId").asString());

        String config = "/api/device/v1/config";
        assertThat(deviceCall(device, config, device.token("GET", config, now())).statusCode()).isEqualTo(403);
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve")).andExpect(status().isOk());

        String token = device.token("GET", config, now());
        HttpResponse<String> ok = deviceCall(device, config, token);
        assertThat(ok.statusCode()).isEqualTo(200);
        // The configuration arrives signed, and checks out as the device checks it.
        JsonNode signed = TestSigning.verifiedConfig(ok.body());
        assertThat(signed.get("deviceId").asString()).isEqualTo(device.deviceId.toString());
        assertThat(signed.get("roles").toString()).isEqualTo("[\"client\"]");
        assertThat(signed.get("peers").isEmpty()).isTrue();
        assertThat(ok.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        assertThat(deviceCall(device, config, token).body()).contains("token_replayed");
        // A token signed for another path does not work for this one, whatever the query string says.
        assertThat(deviceCall(device, config + "?path=/api/device/v1/status",
                device.token("GET", "/api/device/v1/status", now())).statusCode()).isEqualTo(401);
        assertThat(send(request(config).GET()).statusCode()).isEqualTo(401);
        // The device API never starts a session.
        assertThat(ok.headers().allValues("Set-Cookie")).isEmpty();
    }

    private HttpResponse<String> deviceCall(TestDevice device, String path, String token) throws Exception {
        return send(request(path).header("Authorization", "Bearer " + token).GET());
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String setCookie(HttpResponse<String> response, String name) {
        return response.headers().allValues("Set-Cookie").stream().filter(c -> c.startsWith(name + "="))
                .filter(c -> !c.contains("Max-Age=0")).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("no " + name + " cookie in " + response.headers().map()));
    }

    private static String value(String setCookie) {
        return setCookie.substring(setCookie.indexOf('=') + 1, setCookie.indexOf(';'));
    }
}
