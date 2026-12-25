package com.smartaxus.vpn.local.cloud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** P2.1-13: HTTPS only (plain HTTP only to this machine), no redirects, a time limit on every request. */
class CloudClientTest {

    @TempDir
    Path temp;

    private HttpServer stub;

    @AfterEach
    void stop() {
        if (stub != null) {
            stub.stop(0);
        }
    }

    @Test
    void onlyHttpsOrLoopbackHttpIsAccepted() {
        assertThat(CloudClient.checkedBase("https://cloud.example").toString()).isEqualTo("https://cloud.example");
        assertThat(CloudClient.checkedBase("https://cloud.example/base/").toString())
                .isEqualTo("https://cloud.example/base");
        assertThat(CloudClient.checkedBase("http://127.0.0.1:8085").toString()).isEqualTo("http://127.0.0.1:8085");
        assertThat(CloudClient.checkedBase("http://localhost:8085").toString()).isEqualTo("http://localhost:8085");
        assertThat(CloudClient.checkedBase("http://[::1]:8085").toString()).isEqualTo("http://[::1]:8085");
        for (String bad : new String[] {"http://cloud.example", "http://10.0.0.5:8085", "http://127.0.0.1.nip.io",
                "ftp://cloud.example", "https://user:pw@cloud.example", "https://cloud.example/?x=1", "cloud.example",
                "", "https://"}) {
            assertThatThrownBy(() -> CloudClient.checkedBase(bad)).as(bad).isInstanceOf(IllegalStateException.class);
        }
    }

    @Test
    void aRedirectIsNotFollowed() throws Exception {
        AtomicInteger elsewhere = new AtomicInteger();
        stub = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        stub.createContext("/api/server/v1/status", exchange -> {
            exchange.getResponseHeaders().set("Location", "/elsewhere");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        stub.createContext("/elsewhere", exchange -> {
            elsewhere.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        stub.start();
        CloudClient client = new CloudClient("http://127.0.0.1:" + stub.getAddress().getPort(), Duration.ofSeconds(2),
                Duration.ofSeconds(2), Clock.systemUTC());
        IdentityKey key = IdentityKey.loadOrCreate(temp.resolve("keys")).key();
        assertThatThrownBy(() -> client.status(key)).isInstanceOfSatisfying(CloudException.class,
                e -> assertThat(e.kind()).isEqualTo(CloudException.Kind.BAD_ANSWER));
        assertThat(elsewhere).hasValue(0);
    }

    @Test
    void aSlowCloudIsGivenUpOn() throws Exception {
        stub = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        stub.createContext("/api/server/v1/status", exchange -> {
            try {
                Thread.sleep(5_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        stub.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        stub.start();
        CloudClient client = new CloudClient("http://127.0.0.1:" + stub.getAddress().getPort(), Duration.ofSeconds(1),
                Duration.ofMillis(500), Clock.systemUTC());
        IdentityKey key = IdentityKey.loadOrCreate(temp.resolve("keys")).key();
        long start = System.nanoTime();
        assertThatThrownBy(() -> client.status(key)).isInstanceOfSatisfying(CloudException.class,
                e -> assertThat(e.reason()).isEqualTo("cloud_unreachable"));
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(4));
    }

    @Test
    void aRefusalKeepsOnlyASafeErrorWord() throws Exception {
        stub = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        stub.createContext("/api/server/v1/status", exchange -> {
            byte[] body = "{\"error\":\"<script>alert(1)</script>\",\"message\":\"x\"}".getBytes();
            exchange.sendResponseHeaders(401, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        stub.start();
        CloudClient client = new CloudClient("http://127.0.0.1:" + stub.getAddress().getPort(), Duration.ofSeconds(2),
                Duration.ofSeconds(2), Clock.systemUTC());
        IdentityKey key = IdentityKey.loadOrCreate(temp.resolve("keys")).key();
        assertThatThrownBy(() -> client.status(key)).isInstanceOfSatisfying(CloudException.class, e -> {
            assertThat(e.status()).isEqualTo(401);
            assertThat(e.error()).isNull();
            assertThat(e.reason()).isEqualTo("cloud_refused_401");
        });
    }
}
