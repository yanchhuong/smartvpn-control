package com.smartaxus.vpn.local.cloud;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Talks to Smart Axus Cloud, always outward (D-SVPN-024, plan section 2). Cloud never connects in.
 *
 * <ul>
 * <li>HTTPS only. Plain HTTP is accepted only to a loopback address, for development.</li>
 * <li>Redirects are never followed: a redirect could carry a signed request somewhere else.</li>
 * <li>Every request has a time limit, and an answer larger than {@value #MAX_ANSWER_BYTES} bytes is
 * refused ({@value #MAX_SNAPSHOT_ANSWER_BYTES} for a device list page).</li>
 * <li>Nothing sent or received is logged here: the request carries a code or a token.</li>
 * </ul>
 */
public class CloudClient {

    static final int MAX_ANSWER_BYTES = 64 * 1024;
    /** A snapshot answer: a page of up to 1,000 devices and 1,000 connections (slice 2.2). */
    static final int MAX_SNAPSHOT_ANSWER_BYTES = 1024 * 1024;
    public static final String REGISTER_PATH = "/api/server/v1/register";
    public static final String STATUS_PATH = "/api/server/v1/status";
    public static final String SNAPSHOT_PATH = "/api/server/v1/snapshot";
    private static final Pattern ERROR_WORD = Pattern.compile("[a-z0-9_]{1,48}");
    private static final Pattern STATUS = Pattern.compile("PENDING|APPROVED|REJECTED|REVOKED");

    private final URI base;
    private final HttpClient http;
    private final Duration requestTimeout;
    private final Clock clock;
    private final JsonMapper json = JsonMapper.builder().build();

    /**
     * @param url Cloud's address, such as {@code https://cloud.example}; set at installation
     */
    public CloudClient(String url, Duration connectTimeout, Duration requestTimeout, Clock clock) {
        this.base = checkedBase(url);
        this.requestTimeout = requestTimeout;
        this.clock = clock;
        this.http = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(connectTimeout)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    /** What Cloud answered to a registration. */
    public record Registered(UUID serverId, UUID tenantId, String status, String identityKeyId) {
    }

    /** What Cloud says about this server now. */
    public record Status(UUID serverId, UUID tenantId, String name, String status) {
    }

    /**
     * A device list answer (slice 2.2): Cloud's key set and one signed page or still-current
     * statement, both still unchecked.
     */
    public record SnapshotAnswer(String keySet, String snapshot) {
    }

    /** Checks the address: HTTPS, or plain HTTP to this machine only. Fails at startup otherwise. */
    static URI checkedBase(String url) {
        URI uri;
        try {
            uri = new URI(url == null ? "" : url.strip());
        } catch (URISyntaxException e) {
            throw new IllegalStateException("The Cloud address is not a valid URL.");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || !(scheme.equals("https") || scheme.equals("http"))) {
            throw new IllegalStateException("The Cloud address must look like https://cloud.example, without a user "
                    + "name, query or fragment.");
        }
        if (scheme.equals("http") && !isLoopback(uri.getHost())) {
            throw new IllegalStateException("The Cloud address must use HTTPS. Plain HTTP is allowed only to this "
                    + "machine (localhost), for development.");
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath().replaceAll("/+$", "");
        return URI.create(scheme + "://" + uri.getRawAuthority() + path);
    }

    private static boolean isLoopback(String host) {
        String h = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        if (h.equalsIgnoreCase("localhost")) {
            return true;
        }
        // Only literal addresses: a name other than localhost is not looked up, so DNS cannot decide.
        if (!h.matches("[0-9.]+|[0-9A-Fa-f:]+")) {
            return false;
        }
        try {
            return InetAddress.getByName(h).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    public URI base() {
        return base;
    }

    /** Registers with a server code and a signed proof. The code is in the body only, never logged. */
    public Registered register(Map<String, Object> body) throws CloudException {
        HttpRequest request = HttpRequest.newBuilder(base.resolve(base.getRawPath() + REGISTER_PATH))
                .timeout(requestTimeout)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)))
                .build();
        JsonNode answer = send(request, 201, MAX_ANSWER_BYTES);
        try {
            return new Registered(UUID.fromString(text(answer, "serverId")), UUID.fromString(text(answer, "tenantId")),
                    status(answer), text(answer, "identityKeyId"));
        } catch (IllegalArgumentException e) {
            throw new CloudException(CloudException.Kind.BAD_ANSWER, 201, null);
        }
    }

    /** This server's status, asked with a request signed by its identity key. */
    public Status status(IdentityKey key) throws CloudException {
        JsonNode answer = send(signedGet(key, STATUS_PATH), 200, MAX_ANSWER_BYTES);
        try {
            return new Status(UUID.fromString(text(answer, "serverId")), UUID.fromString(text(answer, "tenantId")),
                    text(answer, "name"), status(answer));
        } catch (IllegalArgumentException e) {
            throw new CloudException(CloudException.Kind.BAD_ANSWER, 200, null);
        }
    }

    /** Page 1 of the tenant's current device list. */
    public SnapshotAnswer snapshot(IdentityKey key) throws CloudException {
        return snapshotAnswer(key, SNAPSHOT_PATH);
    }

    /** A still-current statement for {@code version}, or page 1 of a newer version. */
    public SnapshotAnswer snapshotSince(IdentityKey key, long version) throws CloudException {
        return snapshotAnswer(key, SNAPSHOT_PATH + "/since/" + version);
    }

    /** Page {@code page} of {@code version}. Every parameter is in the path, so the token covers it. */
    public SnapshotAnswer snapshotPage(IdentityKey key, long version, int page) throws CloudException {
        return snapshotAnswer(key, SNAPSHOT_PATH + "/" + version + "/pages/" + page);
    }

    private SnapshotAnswer snapshotAnswer(IdentityKey key, String path) throws CloudException {
        JsonNode answer = send(signedGet(key, path), 200, MAX_SNAPSHOT_ANSWER_BYTES);
        java.util.Set<String> names = new java.util.TreeSet<>();
        answer.properties().forEach(e -> names.add(e.getKey()));
        JsonNode keySet = answer.get("keySet");
        JsonNode snapshot = answer.get("snapshot");
        if (!names.equals(java.util.Set.of("keySet", "snapshot")) || !keySet.isString() || !snapshot.isString()) {
            throw new CloudException(CloudException.Kind.BAD_ANSWER, 200, null);
        }
        return new SnapshotAnswer(keySet.asString(), snapshot.asString());
    }

    /** A GET signed for this one request by the identity key (slice 2.1 contract). */
    private HttpRequest signedGet(IdentityKey key, String relativePath) {
        String path = base.getRawPath() + relativePath;
        return HttpRequest.newBuilder(base.resolve(path))
                .timeout(requestTimeout)
                .header("Accept", "application/json")
                .header("Authorization", "Bearer " + ServerTokens.forRequest(key, "GET", path, clock.instant()))
                .GET()
                .build();
    }

    private JsonNode send(HttpRequest request, int expected, int maxBytes) throws CloudException {
        HttpResponse<InputStream> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (IOException e) {
            throw new CloudException(CloudException.Kind.UNREACHABLE, 0, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CloudException(CloudException.Kind.UNREACHABLE, 0, null);
        }
        byte[] bytes;
        try (InputStream in = response.body()) {
            bytes = in.readNBytes(maxBytes + 1);
        } catch (IOException e) {
            throw new CloudException(CloudException.Kind.UNREACHABLE, 0, null);
        }
        int status = response.statusCode();
        if (status >= 300 && status < 400) {
            throw new CloudException(CloudException.Kind.BAD_ANSWER, status, null);
        }
        if (bytes.length > maxBytes) {
            throw new CloudException(CloudException.Kind.BAD_ANSWER, status, null);
        }
        JsonNode node = parse(bytes);
        if (status != expected) {
            String error = node == null ? null : node.path("error").asString(null);
            throw new CloudException(CloudException.Kind.REFUSED, status,
                    error != null && ERROR_WORD.matcher(error).matches() ? error : null);
        }
        if (node == null || !node.isObject()) {
            throw new CloudException(CloudException.Kind.BAD_ANSWER, status, null);
        }
        return node;
    }

    private JsonNode parse(byte[] bytes) {
        try {
            return bytes.length == 0 ? null : json.readTree(new String(bytes, StandardCharsets.UTF_8));
        } catch (JacksonException e) {
            return null;
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || !value.isString() || value.asString().length() > 200) {
            throw new IllegalArgumentException(field);
        }
        return value.asString();
    }

    private static String status(JsonNode node) {
        String value = text(node, "status");
        if (!STATUS.matcher(value).matches()) {
            throw new IllegalArgumentException("status");
        }
        return value;
    }

    /** The registration request body, in the field order of the contract. */
    public static Map<String, Object> registerBody(String code, String serverName, String identityPublicKey,
            String timestamp, String proof) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("serverName", serverName);
        body.put("identityPublicKey", identityPublicKey);
        body.put("timestamp", timestamp);
        body.put("proof", proof);
        return body;
    }
}
