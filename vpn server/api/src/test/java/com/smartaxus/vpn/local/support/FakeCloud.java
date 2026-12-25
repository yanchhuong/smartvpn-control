package com.smartaxus.vpn.local.support;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import com.smartaxus.vpn.local.cloud.IdentityKey;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A stand-in for Smart Axus Cloud's server API, on a loopback port, for the Local Server's tests.
 * It checks what the real Cloud checks: the registration proof against the public key sent, and each
 * status request's token (type, audience, key, method, path, lifetime, replay) against the key of
 * the registered server. Tests set what it answers.
 *
 * <p>It also serves the device list of slice 2.2 (plan section 4.2): pages and still-current
 * statements signed with its own snapshot key, listed in a key set signed by its own root, which the
 * tests' Local Server trusts as its development root. Tests set the list and can tamper with what is
 * signed, to check every refusal.
 *
 * <p>The real Cloud is tested against the same contract in cloud-api (ServerRegistrationTest and the
 * snapshot tests).
 */
public final class FakeCloud {

    public static final String CODE = "ABCD-EFGH-JKMN";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static FakeCloud instance;

    private final HttpServer server;
    public volatile String status = "PENDING";
    /** When set, every request is answered with this HTTP status and error word. */
    public volatile int failStatus;
    public volatile String failError;
    /** When true, requests get no answer at all: the connection is closed. */
    public volatile boolean down;
    public volatile UUID serverId;
    public volatile UUID tenantId = UUID.randomUUID();
    public volatile String serverName;
    public volatile byte[] registeredKey;
    /** The last proof and token received, for the test that searches the logs for them. */
    public volatile String lastProof;
    public volatile String lastToken;
    public final AtomicInteger registrations = new AtomicInteger();
    public final AtomicInteger statusRequests = new AtomicInteger();
    /** Everything the stand-in refused, as error words: a test asserts it is empty. */
    public final Set<String> refusals = java.util.Collections.synchronizedSet(new HashSet<>());
    private final Set<String> usedJtis = java.util.Collections.synchronizedSet(new HashSet<>());

    // ---- Device list (slice 2.2) -------------------------------------------------------------------

    public static final String SNAPSHOT_PATH = "/api/server/v1/snapshot";

    public record Device(UUID id, String name, String status, String tunnelAddress, String endpoint,
            Instant lastSeenAt, String identityKeyId, String wireguardPublicKey) {

        public Device withStatus(String newStatus) {
            return new Device(id, name, newStatus, tunnelAddress, endpoint, lastSeenAt, identityKeyId,
                    wireguardPublicKey);
        }
    }

    public record Connection(UUID id, UUID deviceA, UUID deviceB, Instant createdAt) {
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private final KeyPair root = ed25519();
    private final KeyPair snapshotKey = ed25519();
    private final KeyPair configKey = ed25519();
    /** The online keys' dates, fixed at start: the tests' clock moves a few days at most. */
    private final Instant keysFrom = Instant.now().truncatedTo(ChronoUnit.SECONDS).minus(Duration.ofDays(1));
    private final AtomicInteger addresses = new AtomicInteger();
    /** Signing times come from the tests' clock, which the Local Server also uses. */
    public volatile Clock clock = Clock.systemUTC();
    public volatile long snapshotVersion;
    public volatile List<Device> devices;
    public volatile List<Connection> connections;
    public volatile int pageSize;
    public volatile Duration snapshotLifetime;
    /** The key set sent with every snapshot answer. */
    public volatile String keySet;
    /** Changes each page's or statement's payload just before it is signed. */
    public volatile UnaryOperator<Map<String, Object>> tamper;
    /** Signs with the device-configuration key instead of the snapshot key. */
    public volatile boolean signWithConfigKey;
    /** Signs with this JWS type instead of the right one. */
    public volatile String typeOverride;
    /** When set, the whole body of every snapshot answer. */
    public volatile byte[] rawSnapshotAnswer;
    public final AtomicInteger snapshotRequests = new AtomicInteger();

    private FakeCloud() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.createContext("/api/server/v1/register", this::register);
        server.createContext("/api/server/v1/status", this::status);
        server.createContext(SNAPSHOT_PATH, this::snapshot);
        resetDeviceList();
        server.start();
    }

    /** The one stand-in of this test run, started on first use. */
    public static synchronized FakeCloud get() {
        if (instance == null) {
            instance = new FakeCloud();
        }
        return instance;
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** Back to no server registered, everything working. */
    public synchronized void reset() {
        status = "PENDING";
        failStatus = 0;
        failError = null;
        down = false;
        serverId = null;
        serverName = null;
        registeredKey = null;
        tenantId = UUID.randomUUID();
        registrations.set(0);
        statusRequests.set(0);
        refusals.clear();
        resetDeviceList();
    }

    private void resetDeviceList() {
        clock = Clock.systemUTC();
        snapshotVersion = 1000;
        devices = List.of();
        connections = List.of();
        pageSize = 1000;
        snapshotLifetime = Duration.ofHours(72);
        keySet = keySet(1, root);
        tamper = null;
        signWithConfigKey = false;
        typeOverride = null;
        rawSnapshotAnswer = null;
        snapshotRequests.set(0);
    }

    /** The root key the tests' Local Server trusts: Base64url of the raw key. */
    public String rootPublicKey() {
        return b64url(raw(root));
    }

    /** A key set listing a configuration key, the snapshot key and a key with a purpose not yet used. */
    public String keySet(long version) {
        return keySet(version, root);
    }

    /** The same key set, but signed by a root no Local Server trusts. */
    public String keySetSignedByAnotherRoot(long version) {
        return keySet(version, ed25519());
    }

    private String keySet(long version, KeyPair signer) {
        List<Map<String, Object>> keys = new ArrayList<>();
        keys.add(keyEntry(configKey, "device-config"));
        keys.add(keyEntry(snapshotKey, "server-snapshot"));
        keys.add(keyEntry(ed25519(), "local-server-credentials"));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("version", version);
        payload.put("issuedAt", keysFrom.toString());
        payload.put("keys", keys);
        return sign("svpn-keyset+jws", raw(signer), signer, JSON.writeValueAsBytes(payload));
    }

    private Map<String, Object> keyEntry(KeyPair key, String purpose) {
        Map<String, Object> k = new LinkedHashMap<>();
        k.put("kid", keyId(raw(key)));
        k.put("purpose", purpose);
        k.put("publicKey", b64url(raw(key)));
        k.put("notBefore", keysFrom.toString());
        k.put("notAfter", keysFrom.plus(Duration.ofDays(90)).toString());
        return k;
    }

    /** A new approved device with its own keys and the next tunnel address. */
    public Device newDevice(String name) {
        int n = addresses.incrementAndGet();
        byte[] identity = new byte[32];
        byte[] wireguard = new byte[32];
        RANDOM.nextBytes(identity);
        RANDOM.nextBytes(wireguard);
        return new Device(UUID.randomUUID(), name, "APPROVED", "100.97." + (n / 256) + "." + (n % 256),
                "203.0.113." + (n % 250 + 1) + ":51820", clock.instant().truncatedTo(ChronoUnit.SECONDS),
                keyId(identity), Base64.getEncoder().encodeToString(wireguard));
    }

    public Connection connect(Device a, Device b) {
        return new Connection(UUID.randomUUID(), a.id(), b.id(), clock.instant().truncatedTo(ChronoUnit.SECONDS));
    }

    public int pageCount() {
        int most = Math.max(devices.size(), connections.size());
        return Math.max(1, (most + pageSize - 1) / pageSize);
    }

    private void snapshot(HttpExchange exchange) throws IOException {
        snapshotRequests.incrementAndGet();
        if (down) {
            exchange.close();
            return;
        }
        String path = exchange.getRequestURI().getRawPath();
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        lastToken = header == null ? null : header.replaceFirst("^Bearer ", "");
        String error = checkToken(header, exchange.getRequestMethod(), path);
        if (error != null) {
            refuse(exchange, 401, error);
            return;
        }
        if (failStatus != 0) {
            answer(exchange, failStatus, Map.of("error", failError == null ? "refused" : failError));
            return;
        }
        if ("REVOKED".equals(status) || "REJECTED".equals(status)) {
            answer(exchange, 401, Map.of("error", "server_" + status.toLowerCase()));
            return;
        }
        if (!"APPROVED".equals(status)) {
            answer(exchange, 403, Map.of("error", "server_not_approved"));
            return;
        }
        if (rawSnapshotAnswer != null) {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, rawSnapshotAnswer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(rawSnapshotAnswer);
            }
            return;
        }
        String rest = path.substring(SNAPSHOT_PATH.length());
        long version = snapshotVersion;
        int pages = pageCount();
        String jws;
        if (rest.isEmpty()) {
            jws = page(version, 1, pages);
        } else if (rest.matches("/since/[0-9]{1,18}")) {
            long since = Long.parseLong(rest.substring("/since/".length()));
            if (since > version) {
                answer(exchange, 409, Map.of("error", "snapshot_version_unknown"));
                return;
            }
            jws = since == version ? current(version, pages) : page(version, 1, pages);
        } else if (rest.matches("/[0-9]{1,18}/pages/[0-9]{1,6}")) {
            String[] parts = rest.split("/");
            if (Long.parseLong(parts[1]) != version) {
                answer(exchange, 409, Map.of("error", "snapshot_version_gone"));
                return;
            }
            int n = Integer.parseInt(parts[3]);
            if (n < 1 || n > pages) {
                answer(exchange, 404, Map.of("error", "page_not_found"));
                return;
            }
            jws = page(version, n, pages);
        } else {
            answer(exchange, 404, Map.of("error", "not_found"));
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keySet", keySet);
        body.put("snapshot", jws);
        answer(exchange, 200, body);
    }

    private String page(long version, int page, int pageCount) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("snapshotVersion", version);
        p.put("page", page);
        p.put("pageCount", pageCount);
        p.put("tenantId", tenantId.toString());
        p.put("serverId", serverId.toString());
        times(p);
        List<Map<String, Object>> ds = new ArrayList<>();
        for (Device d : slice(devices, page)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", d.id().toString());
            m.put("name", d.name());
            m.put("status", d.status());
            m.put("tunnelAddress", d.tunnelAddress());
            m.put("endpoint", d.endpoint());
            m.put("lastSeenAt", d.lastSeenAt() == null ? null : d.lastSeenAt().toString());
            m.put("identityKeyId", d.identityKeyId());
            m.put("wireguardPublicKey", d.wireguardPublicKey());
            ds.add(m);
        }
        List<Map<String, Object>> cs = new ArrayList<>();
        for (Connection c : slice(connections, page)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", c.id().toString());
            m.put("deviceA", c.deviceA().toString());
            m.put("deviceB", c.deviceB().toString());
            m.put("createdAt", c.createdAt().toString());
            cs.add(m);
        }
        p.put("devices", ds);
        p.put("connections", cs);
        return signSnapshot("svpn-snapshot+jws", p);
    }

    private String current(long version, int pageCount) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("snapshotVersion", version);
        p.put("pageCount", pageCount);
        p.put("tenantId", tenantId.toString());
        p.put("serverId", serverId.toString());
        times(p);
        return signSnapshot("svpn-snapshot-current+jws", p);
    }

    private void times(Map<String, Object> p) {
        Instant issued = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        p.put("issuedAt", issued.toString());
        p.put("expiresAt", issued.plus(snapshotLifetime).toString());
    }

    private <T> List<T> slice(List<T> all, int page) {
        int from = Math.min(all.size(), (page - 1) * pageSize);
        return all.subList(from, Math.min(all.size(), from + pageSize));
    }

    private String signSnapshot(String type, Map<String, Object> payload) {
        UnaryOperator<Map<String, Object>> t = tamper;
        Map<String, Object> p = t == null ? payload : t.apply(new LinkedHashMap<>(payload));
        KeyPair key = signWithConfigKey ? configKey : snapshotKey;
        return sign(typeOverride == null ? type : typeOverride, raw(key), key, JSON.writeValueAsBytes(p));
    }

    private static String sign(String type, byte[] rawPublicKey, KeyPair key, byte[] payload) {
        Map<String, String> header = new LinkedHashMap<>();
        header.put("alg", "EdDSA");
        header.put("typ", type);
        header.put("kid", keyId(rawPublicKey));
        String input = b64url(JSON.writeValueAsBytes(header)) + "." + b64url(payload);
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(key.getPrivate());
            signer.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + b64url(signer.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyPair ed25519() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] raw(KeyPair key) {
        byte[] encoded = key.getPublic().getEncoded();
        return java.util.Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
    }

    private static String b64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private void register(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            answer(exchange, 405, Map.of("error", "method_not_allowed"));
            return;
        }
        if (down) {
            exchange.close();
            return;
        }
        JsonNode body = JSON.readTree(read(exchange));
        if (failStatus != 0) {
            answer(exchange, failStatus, Map.of("error", failError == null ? "refused" : failError));
            return;
        }
        Set<String> fields = new HashSet<>();
        body.propertyNames().forEach(fields::add);
        if (!fields.equals(Set.of("code", "serverName", "identityPublicKey", "timestamp", "proof"))) {
            refuse(exchange, 400, "bad_request");
            return;
        }
        String code = body.get("code").asString();
        String key = body.get("identityPublicKey").asString();
        String name = body.get("serverName").asString();
        String timestamp = body.get("timestamp").asString();
        lastProof = body.get("proof").asString();
        byte[] raw = Base64.getDecoder().decode(key);
        String message = String.join("\n", "smartvpn-server-register-v1", code, key, name, timestamp);
        if (!IdentityKey.verify(raw, message.getBytes(StandardCharsets.UTF_8),
                Base64.getUrlDecoder().decode(body.get("proof").asString()))) {
            refuse(exchange, 400, "invalid_proof");
            return;
        }
        if (!CODE.replace("-", "").equals(code)) {
            answer(exchange, 403, Map.of("error", "invalid_enrollment_code"));
            return;
        }
        synchronized (this) {
            if (registeredKey != null && java.util.Arrays.equals(registeredKey, raw)) {
                answer(exchange, 409, Map.of("error", "identity_key_in_use"));
                return;
            }
            registeredKey = raw;
            serverId = UUID.randomUUID();
            serverName = name;
            registrations.incrementAndGet();
        }
        answer(exchange, 201, Map.of("serverId", serverId.toString(), "tenantId", tenantId.toString(),
                "status", "PENDING", "identityKeyId", keyId(raw)));
    }

    private void status(HttpExchange exchange) throws IOException {
        statusRequests.incrementAndGet();
        if (down) {
            exchange.close();
            return;
        }
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        lastToken = header == null ? null : header.replaceFirst("^Bearer ", "");
        String error = checkToken(header, exchange.getRequestMethod(), exchange.getRequestURI().getRawPath());
        if (error != null) {
            refuse(exchange, 401, error);
            return;
        }
        if (failStatus != 0) {
            answer(exchange, failStatus, Map.of("error", failError == null ? "refused" : failError));
            return;
        }
        answer(exchange, 200, Map.of("serverId", serverId.toString(), "tenantId", tenantId.toString(),
                "name", serverName, "status", status));
    }

    /** What ServerTokenVerifier checks, in short. Null if the token is good. */
    private String checkToken(String header, String method, String path) {
        if (header == null || !header.startsWith("Bearer ") || registeredKey == null) {
            return "invalid_token";
        }
        String[] parts = header.substring(7).split("\\.");
        if (parts.length != 3) {
            return "invalid_token";
        }
        JsonNode h = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
        JsonNode c = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        Set<String> headerFields = new HashSet<>();
        h.propertyNames().forEach(headerFields::add);
        if (!headerFields.equals(Set.of("alg", "typ", "kid")) || !"EdDSA".equals(h.get("alg").asString())
                || !"svpn-server+jwt".equals(h.get("typ").asString()) || !keyId(registeredKey).equals(h.get("kid")
                .asString())) {
            return "invalid_token";
        }
        if (!IdentityKey.verify(registeredKey, (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII),
                Base64.getUrlDecoder().decode(parts[2]))) {
            return "invalid_token";
        }
        long now = Instant.now().getEpochSecond();
        long iat = c.get("iat").asLong();
        long exp = c.get("exp").asLong();
        if (!h.get("kid").asString().equals(c.get("sub").asString())
                || !"smartvpn-server-api".equals(c.get("aud").asString())
                || !method.equals(c.get("htm").asString()) || !path.equals(c.get("htu").asString())
                || exp <= iat || exp - iat > 300) {
            return "invalid_token";
        }
        // The test clock may differ from the real one, so only the lifetime is checked here.
        if (!usedJtis.add(c.get("jti").asString())) {
            return "token_replayed";
        }
        return null;
    }

    private void refuse(HttpExchange exchange, int code, String error) throws IOException {
        refusals.add(error);
        answer(exchange, code, Map.of("error", error));
    }

    private static String read(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void answer(HttpExchange exchange, int code, Map<String, ?> body) throws IOException {
        byte[] bytes = JSON.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(code, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static String keyId(byte[] raw) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    java.security.MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
