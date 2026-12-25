package com.smartaxus.vpn.cloud.device;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.signing.SigningKeys;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import com.smartaxus.vpn.cloud.support.TestSigning;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import tools.jackson.databind.JsonNode;

/**
 * D-SVPN-019 and D-SVPN-018 as a device sees them: a signed, short-lived, numbered configuration in
 * exactly the agreed form, and the endpoint a device reports so its peers can reach it.
 */
class DeviceConfigTest extends IntegrationTest {

    private static final String CONFIG = "/api/device/v1/config";
    private static final String ENDPOINT = "/api/device/v1/endpoint";

    @Test
    void theConfigurationIsSignedShortLivedAndNumberedUpward() throws Exception {
        TestAdmin admin = newTenant("Signed configuration");
        TestDevice laptop = approved(admin, "laptop");
        TestDevice server = approved(admin, "server");
        connect(admin, laptop, server);

        String answer = deviceGet(laptop, CONFIG).andExpect(status().isOk()).andReturn().getResponse()
                .getContentAsString();
        JsonNode body = json.readTree(answer);
        // The key set exactly as installed, and the configuration: nothing unsigned beside them.
        assertThat(names(body)).containsExactly("keySet", "config");
        assertThat(body.get("keySet").asString())
                .isEqualTo(Files.readString(TestSigning.get().keySetFile(), StandardCharsets.US_ASCII).strip());
        String header = new String(Base64.getUrlDecoder().decode(body.get("config").asString().split("\\.")[0]),
                StandardCharsets.UTF_8);
        String onlineKid = SigningKeys.keyId(SigningKeys.raw(TestSigning.get().online().getPublic()));
        assertThat(header).isEqualTo("{\"alg\":\"EdDSA\",\"typ\":\"svpn-config+jws\",\"kid\":\"" + onlineKid + "\"}");

        JsonNode c = TestSigning.verifiedConfig(answer);
        assertThat(names(c)).containsExactly("configId", "version", "deviceId", "tenantId", "name", "roles",
                "issuedAt", "expiresAt", "address", "peers");
        assertThat(UUID.fromString(c.get("configId").asString())).isNotNull();
        assertThat(c.get("version").isIntegralNumber()).isTrue();
        assertThat(c.get("deviceId").asString()).isEqualTo(laptop.deviceId.toString());
        assertThat(c.get("tenantId").asString()).isEqualTo(admin.tenantId().toString());
        assertThat(c.get("name").asString()).isEqualTo("laptop");
        assertThat(c.get("roles").toString()).isEqualTo("[\"client\"]");
        // RFC 3339 times in whole seconds: issued now, for 72 hours (D-SVPN-026).
        assertThat(c.get("issuedAt").asString()).matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ");
        assertThat(c.get("expiresAt").asString()).matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ");
        Instant issued = Instant.parse(c.get("issuedAt").asString());
        assertThat(issued).isEqualTo(now().truncatedTo(ChronoUnit.SECONDS));
        assertThat(Instant.parse(c.get("expiresAt").asString())).isEqualTo(issued.plus(Duration.ofHours(72)));
        assertThat(c.get("address").asString()).matches("100\\.\\d{1,3}\\.1\\.\\d{1,3}/32");

        JsonNode peer = c.get("peers").get(0);
        assertThat(names(peer)).containsExactly("deviceId", "name", "wireguardPublicKey", "allowedIps", "endpoint");
        assertThat(peer.get("deviceId").asString()).isEqualTo(server.deviceId.toString());
        assertThat(peer.get("wireguardPublicKey").asString()).isEqualTo(server.wireguardPublicKey()).hasSize(44);
        assertThat(peer.get("allowedIps").toString())
                .isEqualTo("[\"" + config(server).get("address").asString() + "\"]");
        assertThat(peer.get("endpoint").isNull()).isTrue();   // there, and null: the server has given none

        // Every configuration has a new ID and a higher number, across all devices, so a device
        // can refuse an older one.
        JsonNode again = config(laptop);
        assertThat(again.get("configId").asString()).isNotEqualTo(c.get("configId").asString());
        assertThat(again.get("version").asLong()).isGreaterThan(c.get("version").asLong());
        assertThat(config(server).get("version").asLong()).isGreaterThan(again.get("version").asLong());
    }

    @Test
    void aDeviceSaysWhereItCanBeReachedAndItsPeersAreTold() throws Exception {
        TestAdmin admin = newTenant("Endpoints");
        TestDevice server = approved(admin, "server");
        TestDevice laptop = approved(admin, "laptop");
        connect(admin, laptop, server);

        devicePut(server, ENDPOINT, Map.of("endpoint", "198.51.100.20:51820")).andExpect(status().isOk())
                .andExpect(jsonPath("$.endpoint").value("198.51.100.20:51820"));
        assertThat(peerEndpoint(laptop)).isEqualTo("198.51.100.20:51820");
        admin.session().perform(get("/api/v1/devices/" + server.deviceId)).andExpect(status().isOk())
                .andExpect(jsonPath("$.endpoint").value("198.51.100.20:51820"));
        // Recorded once, by the device itself: the same again changes nothing and is not audited again.
        devicePut(server, ENDPOINT, Map.of("endpoint", "198.51.100.20:51820")).andExpect(status().isOk());
        assertThat(audits(server, "DEVICE_ENDPOINT_SET")).containsExactly("DEVICE " + server.deviceId
                + " {\"endpoint\": \"198.51.100.20:51820\"}");

        // IPv6, in its usual short form whatever form the device sent.
        devicePut(server, ENDPOINT, Map.of("endpoint", "[2001:DB8:0:0:0:0:0:20]:51820")).andExpect(status().isOk())
                .andExpect(jsonPath("$.endpoint").value("[2001:db8::20]:51820"));
        assertThat(peerEndpoint(laptop)).isEqualTo("[2001:db8::20]:51820");
        assertThat(audits(server, "DEVICE_ENDPOINT_SET")).hasSize(2);

        // Cleared: the server only dials out. The answer and the peers say so with null.
        JsonNode cleared = body(devicePut(server, ENDPOINT, "{\"endpoint\":null}").andExpect(status().isOk()));
        assertThat(cleared.has("endpoint")).isTrue();
        assertThat(cleared.get("endpoint").isNull()).isTrue();
        assertThat(config(laptop).get("peers").get(0).get("endpoint").isNull()).isTrue();
        devicePut(server, ENDPOINT, "{\"endpoint\":null}").andExpect(status().isOk());
        assertThat(audits(server, "DEVICE_ENDPOINT_CLEARED")).containsExactly("DEVICE " + server.deviceId + " {}");
        Map<String, Object> row = owner.sql("""
                        SELECT endpoint_address, endpoint_port, endpoint_updated_at FROM devices WHERE id = :d""")
                .param("d", server.deviceId).query().singleRow();
        assertThat(row.get("endpoint_address")).isNull();
        assertThat(row.get("endpoint_port")).isNull();
        assertThat(row.get("endpoint_updated_at")).isNotNull();
    }

    @Test
    void onlyOneReachableAddressAndPortIsAccepted() throws Exception {
        TestAdmin admin = newTenant("Bad endpoints");
        TestDevice device = approved(admin, "device");
        String address = config(device).get("address").asString();
        String net = address.substring(0, address.indexOf(".1."));   // such as 100.97
        devicePut(device, ENDPOINT, Map.of("endpoint", "198.51.100.7:51820")).andExpect(status().isOk());

        List<String> bad = List.of(
                "vpn.example.com:51820",           // host names are never looked up
                "localhost:51820",
                "198.51.100.7",                    // no port
                "198.51.100.7:",
                "198.51.100.7:0",
                "198.51.100.7:65536",
                "198.51.100.7:51820:1",
                "198.51.100.256:51820",
                "198.051.100.7:51820",             // a leading zero, which tools read differently
                " 198.51.100.7:51820",
                "198.51.100.7:51820 ",
                "0.0.0.0:51820",                   // unspecified, loopback, multicast, link-local, broadcast
                "127.0.0.1:51820",
                "224.0.0.1:51820",
                "169.254.10.1:51820",
                "255.255.255.255:51820",
                "2001:db8::1:51820",               // IPv6 needs brackets
                "[2001:db8::1]",
                "[::]:51820",
                "[::1]:51820",
                "[fe80::1]:51820",
                "[fe80::1%en0]:51820",
                "[ff02::1]:51820",
                "[::ffff:198.51.100.7]:51820",     // IPv4 written as IPv6
                "[198.51.100.7]:51820",
                net + ".1.5:51820",                // inside this organization's own tunnel addresses
                net + ".0.1:51820",
                "1".repeat(100),
                "");
        for (String endpoint : bad) {
            devicePut(device, ENDPOINT, Map.of("endpoint", endpoint)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("invalid_endpoint"));
        }
        // Not text, an unknown field, or not JSON at all.
        devicePut(device, ENDPOINT, "{\"endpoint\":[\"198.51.100.8:51820\"]}").andExpect(status().isBadRequest());
        devicePut(device, ENDPOINT, "{\"endpoint\":\"198.51.100.8:51820\",\"note\":1}")
                .andExpect(status().isBadRequest());
        devicePut(device, ENDPOINT, "198.51.100.8:51820").andExpect(status().isBadRequest());

        // None of it changed what was recorded.
        assertThat(owner.sql("SELECT host(endpoint_address) || ':' || endpoint_port FROM devices WHERE id = :d")
                .param("d", device.deviceId).query(String.class).single()).isEqualTo("198.51.100.7:51820");
        assertThat(audits(device, "DEVICE_ENDPOINT_SET")).hasSize(1);

        // Another part of 100.64.0.0/10, such as a carrier's shared addresses, is not this tenant's.
        String elsewhere = "100." + (Integer.parseInt(net.substring(4)) == 127 ? 64 : Integer.parseInt(net.substring(4)) + 1);
        devicePut(device, ENDPOINT, Map.of("endpoint", elsewhere + ".1.5:41641")).andExpect(status().isOk());
    }

    @Test
    void onlyAnApprovedDeviceSetsAnEndpointAndOnlyWithARequestSignedForIt() throws Exception {
        TestAdmin admin = newTenant("Endpoint rights");
        TestDevice pending = enrolled(admin, "pending");
        devicePut(pending, ENDPOINT, Map.of("endpoint", "198.51.100.30:51820")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("device_not_approved"));

        TestDevice device = approved(admin, "device");
        // A token signed for another method or path does not work here.
        for (String[] signedFor : new String[][] {{"GET", ENDPOINT}, {"PUT", CONFIG}}) {
            mvc.perform(put(ENDPOINT).contentType(MediaType.APPLICATION_JSON)
                            .content("{\"endpoint\":\"198.51.100.30:51820\"}")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + device.token(signedFor[0], signedFor[1], now()))
                            .with(r -> {
                                r.setRemoteAddr(device.address);
                                return r;
                            }))
                    .andExpect(status().isUnauthorized());
        }
        mvc.perform(put(ENDPOINT).contentType(MediaType.APPLICATION_JSON).content("{\"endpoint\":null}"))
                .andExpect(status().isUnauthorized());
        // A console session cannot set it.
        admin.session().perform(put(ENDPOINT).contentType(MediaType.APPLICATION_JSON)
                .content("{\"endpoint\":\"198.51.100.30:51820\"}")).andExpect(status().isUnauthorized());

        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/revoke")).andExpect(status().isOk());
        devicePut(device, ENDPOINT, Map.of("endpoint", "198.51.100.30:51820")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_revoked"));
        assertThat(owner.sql("SELECT count(*) FROM devices WHERE endpoint_address = '198.51.100.30'")
                .query(Long.class).single()).isZero();
    }

    // ---- Helpers -------------------------------------------------------------------------------

    private static List<String> names(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.properties().forEach(e -> names.add(e.getKey()));
        return names;
    }

    private void connect(TestAdmin admin, TestDevice a, TestDevice b) throws Exception {
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", a.deviceId.toString(),
                "deviceBId", b.deviceId.toString()))).andExpect(status().isCreated());
    }

    private String peerEndpoint(TestDevice device) throws Exception {
        return config(device).get("peers").get(0).get("endpoint").asString();
    }

    /** Who did it, and what was recorded, for each audit record of {@code action} about the device. */
    private List<String> audits(TestDevice device, String action) {
        return owner.sql("""
                        SELECT actor_type || ' ' || actor_id || ' ' || details FROM audit_events
                        WHERE action = :action AND target_id = :d ORDER BY seq""")
                .param("action", action).param("d", device.deviceId).query(String.class).list();
    }
}
