package com.smartaxus.vpn.local.devicelist;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import com.smartaxus.vpn.local.cloud.Jws;
import com.smartaxus.vpn.local.cloud.KeySet;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads and checks what Cloud signs for the device list (slice 2.2 contract, plan section 4.2): a
 * page ({@value #PAGE_TYPE}) or a still-current statement ({@value #CURRENT_TYPE}). The signature is
 * checked first, with a key the key set lists for {@code server-snapshot}; then the payload must have
 * exactly the fields of the contract, in their forms. Whether it is addressed to this server, and
 * which version and page it is, the caller checks.
 */
final class Snapshots {

    static final String PAGE_TYPE = "svpn-snapshot+jws";
    static final String CURRENT_TYPE = "svpn-snapshot-current+jws";
    static final int MAX_PER_PAGE = 1000;
    /** 65,279 devices make 66 pages; anything far beyond that is not a real list. */
    static final int MAX_PAGES = 1000;
    /** As the Go Engine allows for a device's clock (trust.ClockSkew). */
    static final Duration CLOCK_SKEW = Duration.ofMinutes(10);
    /** Cloud signs for at most 7 days (smartvpn.signing.snapshot-lifetime). */
    static final Duration MAX_LIFETIME = Duration.ofDays(7);

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final Set<String> PAGE_FIELDS = Set.of("snapshotVersion", "page", "pageCount", "tenantId",
            "serverId", "issuedAt", "expiresAt", "devices", "connections");
    private static final Set<String> CURRENT_FIELDS = Set.of("snapshotVersion", "pageCount", "tenantId", "serverId",
            "issuedAt", "expiresAt");
    private static final Set<String> DEVICE_FIELDS = Set.of("id", "name", "status", "tunnelAddress", "endpoint",
            "lastSeenAt", "identityKeyId", "wireguardPublicKey");
    private static final Set<String> CONNECTION_FIELDS = Set.of("id", "deviceA", "deviceB", "createdAt");
    private static final Pattern STATUS = Pattern.compile("PENDING|APPROVED|REJECTED|REVOKED");
    private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})");
    private static final Pattern PRINTABLE = Pattern.compile("[\\x21-\\x7e]{1,255}");

    private Snapshots() {
    }

    /** Something Cloud sent was not accepted. {@code reason} is a fixed word, stored and audited. */
    static final class Refused extends Exception {
        final String reason;

        Refused(String reason) {
            super(reason, null, false, false);
            this.reason = reason;
        }
    }

    record Device(UUID id, String name, String status, String tunnelAddress, String endpoint, Instant lastSeenAt,
            String identityKeyId, String wireguardPublicKey) {
    }

    record Connection(UUID id, UUID deviceA, UUID deviceB, Instant createdAt) {
    }

    record Page(long version, int page, int pageCount, UUID tenantId, UUID serverId, Instant issuedAt,
            Instant expiresAt, List<Device> devices, List<Connection> connections) {
    }

    record Current(long version, int pageCount, UUID tenantId, UUID serverId, Instant issuedAt, Instant expiresAt) {
    }

    /** The JWS type, read without trusting anything yet, to tell a page from a statement. */
    static String type(String jws) throws Refused {
        try {
            return Jws.parse(jws).type();
        } catch (IllegalArgumentException e) {
            throw new Refused("snapshot_malformed");
        }
    }

    static Page page(String jws, KeySet keys, Instant now) throws Refused {
        JsonNode p = verified(jws, PAGE_TYPE, keys, now);
        exactly(p, PAGE_FIELDS);
        long version = version(p);
        int pageCount = count(p.get("pageCount"), MAX_PAGES);
        int page = count(p.get("page"), pageCount);
        Instant issuedAt = time(p.get("issuedAt"));
        Instant expiresAt = time(p.get("expiresAt"));
        checkTimes(issuedAt, expiresAt, now);
        JsonNode devices = p.get("devices");
        JsonNode connections = p.get("connections");
        if (!devices.isArray() || devices.size() > MAX_PER_PAGE || !connections.isArray()
                || connections.size() > MAX_PER_PAGE) {
            throw new Refused("snapshot_malformed");
        }
        List<Device> ds = new ArrayList<>();
        for (JsonNode d : devices) {
            exactly(d, DEVICE_FIELDS);
            ds.add(new Device(uuid(d.get("id")), text(d.get("name"), 63), status(d.get("status")),
                    address(d.get("tunnelAddress")), endpoint(d.get("endpoint")), optionalTime(d.get("lastSeenAt")),
                    keyId(d.get("identityKeyId")), wireguardKey(d.get("wireguardPublicKey"))));
        }
        List<Connection> cs = new ArrayList<>();
        for (JsonNode c : connections) {
            exactly(c, CONNECTION_FIELDS);
            Connection connection = new Connection(uuid(c.get("id")), uuid(c.get("deviceA")), uuid(c.get("deviceB")),
                    time(c.get("createdAt")));
            if (connection.deviceA().equals(connection.deviceB())) {
                throw new Refused("snapshot_malformed");
            }
            cs.add(connection);
        }
        return new Page(version, page, pageCount, uuid(p.get("tenantId")), uuid(p.get("serverId")), issuedAt,
                expiresAt, List.copyOf(ds), List.copyOf(cs));
    }

    static Current current(String jws, KeySet keys, Instant now) throws Refused {
        JsonNode p = verified(jws, CURRENT_TYPE, keys, now);
        exactly(p, CURRENT_FIELDS);
        Instant issuedAt = time(p.get("issuedAt"));
        Instant expiresAt = time(p.get("expiresAt"));
        checkTimes(issuedAt, expiresAt, now);
        return new Current(version(p), count(p.get("pageCount"), MAX_PAGES), uuid(p.get("tenantId")),
                uuid(p.get("serverId")), issuedAt, expiresAt);
    }

    private static JsonNode verified(String jws, String type, KeySet keys, Instant now) throws Refused {
        Jws.Parsed parsed;
        try {
            parsed = Jws.parse(jws);
        } catch (IllegalArgumentException e) {
            throw new Refused("snapshot_malformed");
        }
        if (!type.equals(parsed.type())) {
            throw new Refused("snapshot_wrong_type");
        }
        KeySet.Key key = keys.find(parsed.keyId(), KeySet.PURPOSE_SERVER_SNAPSHOT, now, CLOCK_SKEW)
                .orElseThrow(() -> new Refused("snapshot_key_unknown"));
        if (!Jws.verify(parsed, key.publicKey())) {
            throw new Refused("snapshot_bad_signature");
        }
        try {
            JsonNode node = JSON.readTree(parsed.payload());
            if (node == null || !node.isObject()) {
                throw new Refused("snapshot_malformed");
            }
            return node;
        } catch (JacksonException e) {
            throw new Refused("snapshot_malformed");
        }
    }

    private static void checkTimes(Instant issuedAt, Instant expiresAt, Instant now) throws Refused {
        if (!expiresAt.isAfter(issuedAt) || Duration.between(issuedAt, expiresAt).compareTo(MAX_LIFETIME) > 0
                || issuedAt.isAfter(now.plus(CLOCK_SKEW))) {
            throw new Refused("snapshot_bad_times");
        }
        if (!expiresAt.isAfter(now)) {
            throw new Refused("snapshot_expired");
        }
    }

    private static void exactly(JsonNode node, Set<String> fields) throws Refused {
        if (node == null || !node.isObject()) {
            throw new Refused("snapshot_malformed");
        }
        Set<String> names = new TreeSet<>();
        node.properties().forEach(e -> names.add(e.getKey()));
        if (!names.equals(fields)) {
            throw new Refused("snapshot_malformed");
        }
    }

    private static long version(JsonNode p) throws Refused {
        JsonNode v = p.get("snapshotVersion");
        if (!v.isIntegralNumber() || !v.canConvertToLong() || v.asLong() < 1) {
            throw new Refused("snapshot_malformed");
        }
        return v.asLong();
    }

    private static int count(JsonNode n, int max) throws Refused {
        if (n == null || !n.isIntegralNumber() || !n.canConvertToInt() || n.asInt() < 1 || n.asInt() > max) {
            throw new Refused("snapshot_malformed");
        }
        return n.asInt();
    }

    private static String text(JsonNode n, int maxLength) throws Refused {
        if (n == null || !n.isString() || n.asString().isEmpty() || n.asString().length() > maxLength) {
            throw new Refused("snapshot_malformed");
        }
        return n.asString();
    }

    private static UUID uuid(JsonNode n) throws Refused {
        String s = text(n, 36);
        try {
            UUID id = UUID.fromString(s);
            if (!id.toString().equals(s)) {
                throw new Refused("snapshot_malformed");
            }
            return id;
        } catch (IllegalArgumentException e) {
            throw new Refused("snapshot_malformed");
        }
    }

    private static Instant time(JsonNode n) throws Refused {
        try {
            Instant t = Instant.parse(text(n, 30));
            if (t.getNano() != 0) {
                throw new Refused("snapshot_malformed");
            }
            return t;
        } catch (DateTimeParseException e) {
            throw new Refused("snapshot_malformed");
        }
    }

    private static Instant optionalTime(JsonNode n) throws Refused {
        return n != null && n.isNull() ? null : time(n);
    }

    private static String status(JsonNode n) throws Refused {
        String s = text(n, 10);
        if (!STATUS.matcher(s).matches()) {
            throw new Refused("snapshot_malformed");
        }
        return s;
    }

    /** A tunnel address: null before approval, otherwise an IPv4 address (D-SVPN-018). */
    private static String address(JsonNode n) throws Refused {
        if (n != null && n.isNull()) {
            return null;
        }
        String s = text(n, 15);
        var m = IPV4.matcher(s);
        if (!m.matches()) {
            throw new Refused("snapshot_malformed");
        }
        for (int i = 1; i <= 4; i++) {
            String part = m.group(i);
            if (Integer.parseInt(part) > 255 || (part.length() > 1 && part.startsWith("0"))) {
                throw new Refused("snapshot_malformed");
            }
        }
        try {
            InetAddress.getByName(s);
        } catch (UnknownHostException e) {
            throw new Refused("snapshot_malformed");
        }
        return s;
    }

    /** Where the device can be reached, as it reported it: shown, never used to connect here. */
    private static String endpoint(JsonNode n) throws Refused {
        if (n != null && n.isNull()) {
            return null;
        }
        String s = text(n, 255);
        if (!PRINTABLE.matcher(s).matches()) {
            throw new Refused("snapshot_malformed");
        }
        return s;
    }

    private static String keyId(JsonNode n) throws Refused {
        String s = text(n, 43);
        if (!KEY_ID.matcher(s).matches()) {
            throw new Refused("snapshot_malformed");
        }
        return s;
    }

    /** WireGuard's public key: standard Base64 of 32 bytes, 44 characters. */
    private static String wireguardKey(JsonNode n) throws Refused {
        String s = text(n, 44);
        try {
            byte[] raw = Base64.getDecoder().decode(s);
            if (raw.length != 32 || s.length() != 44 || !Base64.getEncoder().encodeToString(raw).equals(s)) {
                throw new Refused("snapshot_malformed");
            }
        } catch (IllegalArgumentException e) {
            throw new Refused("snapshot_malformed");
        }
        return s;
    }
}
