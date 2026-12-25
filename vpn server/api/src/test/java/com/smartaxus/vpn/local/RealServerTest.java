package com.smartaxus.vpn.local;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.smartaxus.vpn.local.support.IntegrationTest;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import tools.jackson.databind.JsonNode;

/**
 * The application behind its real web server, called over real HTTP. The other tests call the same
 * filters and handlers in-process; this one checks what only the server itself produces: cookie
 * attributes, response headers, body-size limits on the wire, and the address it listens on.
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

        // The CSRF cookie: readable by the dashboard's script, never sent across sites, HTTPS only.
        HttpResponse<String> csrf = send(request("/api/v1/auth/csrf").GET());
        assertThat(csrf.statusCode()).isEqualTo(204);
        String xsrfCookie = setCookie(csrf, "XSRF-TOKEN");
        assertThat(xsrfCookie).contains("SameSite=Strict").contains("Secure").contains("Path=/")
                .doesNotContainIgnoringCase("HttpOnly");
        String xsrf = value(xsrfCookie);

        // Sign-in with the temporary password of a new owner.
        String[] fresh = newUnfinishedOwner();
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
        // The session cookie: not readable by scripts, HTTPS only, never sent across sites, and not
        // named like Cloud's, so the two do not overwrite each other on one host.
        String sessionCookie = setCookie(login, "SMARTVPN_LOCAL_SESSION");
        assertThat(sessionCookie).contains("HttpOnly").contains("Secure").contains("SameSite=Strict");
        assertThat(value(sessionCookie)).hasSizeGreaterThanOrEqualTo(32);
        assertThat(login.headers().allValues("Set-Cookie")).noneMatch(c -> c.startsWith("SMARTVPN_SESSION="));
        assertThat(login.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        // A new CSRF token came with the sign-in.
        String rotated = value(setCookie(login, "XSRF-TOKEN"));
        assertThat(rotated).isNotEqualTo(xsrf);

        String cookies = "SMARTVPN_LOCAL_SESSION=" + value(sessionCookie) + "; XSRF-TOKEN=" + rotated;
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
        for (String path : List.of("/", "/nothing-here", "/api/v1/nothing-here", "/api/device/v1/enroll",
                "/actuator/env", "/actuator/beans", "/error")) {
            HttpResponse<String> answer = send(request(path).GET());
            assertThat(answer.statusCode()).as(path).isIn(401, 404, 500);
            assertThat(answer.body()).as(path).doesNotContain("Whitelabel").doesNotContain("Exception")
                    .doesNotContain("at com.").doesNotContain("at org.").doesNotContain("trace");
        }
        String xsrf = value(setCookie(send(request("/api/v1/auth/csrf").GET()), "XSRF-TOKEN"));
        HttpResponse<String> garbage = send(request("/api/v1/auth/login").header("Cookie", "XSRF-TOKEN=" + xsrf)
                .header("X-XSRF-TOKEN", xsrf).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"email\": ")));
        assertThat(garbage.statusCode()).isEqualTo(400);
        assertThat(garbage.body()).isEqualTo("{\"error\":\"bad_request\",\"message\":\"The request could not be read.\"}");
        HttpResponse<String> notJson = send(request("/api/v1/auth/login").header("Cookie", "XSRF-TOKEN=" + xsrf)
                .header("X-XSRF-TOKEN", xsrf).header("Content-Type", "text/plain")
                .POST(HttpRequest.BodyPublishers.ofString("email=a")));
        assertThat(notJson.statusCode()).isEqualTo(415);
    }

    @Test
    void oversizedBodiesAreRefusedOnTheWire() throws Exception {
        String xsrf = value(setCookie(send(request("/api/v1/auth/csrf").GET()), "XSRF-TOKEN"));
        byte[] big = ("{\"email\":\"a@example.test\",\"password\":\"" + "A".repeat(200_000) + "\"}")
                .getBytes(StandardCharsets.UTF_8);
        // With a declared length: refused before the body is read.
        HttpResponse<String> declared = send(request("/api/v1/auth/login").header("Cookie", "XSRF-TOKEN=" + xsrf)
                .header("X-XSRF-TOKEN", xsrf).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(big)));
        assertThat(declared.statusCode()).isEqualTo(413);
        // Streamed without a length: reading stops at the limit.
        HttpResponse<String> streamed = send(request("/api/v1/auth/login").header("Cookie", "XSRF-TOKEN=" + xsrf)
                .header("X-XSRF-TOKEN", xsrf).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(big))));
        assertThat(streamed.statusCode()).isEqualTo(400);
        // The server is still well.
        assertThat(send(request("/actuator/health").GET()).statusCode()).isEqualTo(200);
    }

    /**
     * Threat T-11: by default the server listens on the loopback address only, so this computer's own
     * network address, which other machines would use, gets no answer.
     */
    @Test
    void theServerListensOnTheLoopbackAddressOnly() throws Exception {
        assertThat(send(request("/actuator/health").GET()).statusCode()).isEqualTo(200);
        Optional<InetAddress> lan = networkAddress();
        Assumptions.assumeTrue(lan.isPresent(), "this computer has no network address besides loopback");
        assertThatThrownBy(() -> {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(lan.get(), port), 2_000);
            }
        }).as("a connection to " + lan.get().getHostAddress() + ":" + port).isInstanceOf(ConnectException.class);
    }

    private static Optional<InetAddress> networkAddress() throws Exception {
        for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!nic.isUp() || nic.isLoopback()) {
                continue;
            }
            for (InetAddress address : Collections.list(nic.getInetAddresses())) {
                if (address instanceof Inet4Address && !address.isLoopbackAddress() && !address.isLinkLocalAddress()) {
                    return Optional.of(address);
                }
            }
        }
        return Optional.empty();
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
