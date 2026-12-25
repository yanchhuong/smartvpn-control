package com.smartaxus.vpn.cloud.device;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessException;
import tools.jackson.databind.JsonNode;

/**
 * D-SVPN-018: each tenant has a random /16 in 100.64.0.0/10; an approved device gets one address in
 * it, outside the first /24, for life; a revoked device's address waits 30 days and is given again
 * only when no never-used one is left. The database holds the same rules whatever the API does.
 */
class TunnelAddressTest extends IntegrationTest {

    @Test
    void eachApprovedDeviceGetsTheNextAddressOfItsTenantsBlockForLife() throws Exception {
        TestAdmin admin = newTenant("Addresses");
        String block = owner.sql("SELECT CAST(ipv4_block AS text) FROM tenants WHERE id = :t")
                .param("t", admin.tenantId()).query(String.class).single();
        assertThat(block).matches("100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.0\\.0/16");
        String net = prefix(admin);

        TestDevice pending = enrolled(admin, "pending");
        TestDevice first = approved(admin, "first");
        TestDevice second = approved(admin, "second");
        TestDevice rejected = enrolled(admin, "rejected");
        admin.session().perform(post("/api/v1/devices/" + rejected.deviceId + "/reject")).andExpect(status().isOk());
        TestDevice third = approved(admin, "third");

        // Approved devices, in order, from the first address after the reserved /24.
        assertThat(address(admin, first)).isEqualTo(net + ".1.0");
        assertThat(address(admin, second)).isEqualTo(net + ".1.1");
        assertThat(address(admin, third)).isEqualTo(net + ".1.2");
        // Undecided and rejected devices have none.
        assertThat(view(admin, pending).get("tunnelAddress").isNull()).isTrue();
        assertThat(view(admin, rejected).get("tunnelAddress").isNull()).isTrue();

        // The approval's audit record says which address was given.
        assertThat(owner.sql("""
                        SELECT details->>'tunnelAddress' FROM audit_events
                        WHERE action = 'DEVICE_APPROVED' AND target_id = :d""")
                .param("d", first.deviceId).query(String.class).single()).isEqualTo(net + ".1.0");

        // The device uses it, and its peers allow exactly it: /32, nothing wider.
        connect(admin, first, second);
        JsonNode mine = config(first);
        assertThat(mine.get("address").asString()).isEqualTo(net + ".1.0/32");
        assertThat(mine.get("peers").get(0).get("allowedIps").toString()).isEqualTo("[\"" + net + ".1.1/32\"]");
        assertThat(config(second).get("peers").get(0).get("allowedIps").toString())
                .isEqualTo("[\"" + net + ".1.0/32\"]");

        // A revoked device keeps its address on record, and the next device gets a never-used one.
        admin.session().perform(post("/api/v1/devices/" + first.deviceId + "/revoke")).andExpect(status().isOk())
                .andExpect(jsonPath("$.tunnelAddress").value(net + ".1.0"));
        assertThat(address(admin, approved(admin, "fourth"))).isEqualTo(net + ".1.3");
        // Even 31 days later: a never-used address still comes first.
        revokedDaysAgo(first, 31);
        assertThat(address(admin, approved(admin, "fifth"))).isEqualTo(net + ".1.4");
    }

    @Test
    void aRevokedAddressComesBackOnlyAfter30DaysAndOnlyWhenNoOtherIsLeft() throws Exception {
        TestAdmin admin = newTenant("Full block");
        TestDevice old = approved(admin, "old");
        String oldAddress = address(admin, old);
        assertThat(oldAddress).isEqualTo(prefix(admin) + ".1.0");
        fillBlock(admin, 257);   // every other device address, up to .255.254, is taken

        TestDevice waiting = enrolled(admin, "waiting");
        approveRefused(admin, waiting);

        admin.session().perform(post("/api/v1/devices/" + old.deviceId + "/revoke")).andExpect(status().isOk());
        approveRefused(admin, waiting);         // held: revoked today
        revokedDaysAgo(old, 29);
        approveRefused(admin, waiting);         // still held
        revokedDaysAgo(old, 31);
        admin.session().perform(post("/api/v1/devices/" + waiting.deviceId + "/approve")).andExpect(status().isOk())
                .andExpect(jsonPath("$.tunnelAddress").value(oldAddress));

        // The old device keeps it on record; one approved device has it.
        assertThat(view(admin, old).get("tunnelAddress").asString()).isEqualTo(oldAddress);
        assertThat(owner.sql("""
                        SELECT count(*) FROM devices
                        WHERE tenant_id = :t AND status = 'APPROVED' AND tunnel_address = CAST(:a AS inet)""")
                .param("t", admin.tenantId()).param("a", oldAddress).query(Long.class).single()).isEqualTo(1);
        assertThat(config(waiting).get("address").asString()).isEqualTo(oldAddress + "/32");
    }

    @Test
    void theDatabaseHoldsTheAddressRulesWhateverTheApiDoes() throws Exception {
        TestAdmin admin = newTenant("Address rules");
        TestDevice a = approved(admin, "a");
        TestDevice pending = enrolled(admin, "pending");
        String net = prefix(admin);
        String aAddress = address(admin, a);

        // An address never changes once given, and is never taken away.
        refused(() -> setAddress(a.deviceId, net + ".9.9/32"), "cannot change once given");
        refused(() -> setAddress(a.deviceId, null), "cannot change once given");
        // A pending device has none.
        refused(() -> setAddress(pending.deviceId, net + ".9.9/32"), "devices_undecided_have_no_address");
        // An approved device has one.
        refused(() -> insertApproved(admin, null), "devices_approved_have_address");
        // Two approved devices of a tenant never share one.
        refused(() -> insertApproved(admin, aAddress + "/32"), "devices_one_address");
        // Only device addresses of the tenant's own block: not the reserved first /24, not the last
        // address, not another block, not a network, not IPv6.
        refused(() -> insertApproved(admin, net + ".0.7/32"), "is not a device address");
        refused(() -> insertApproved(admin, net + ".0.255/32"), "is not a device address");
        refused(() -> insertApproved(admin, net + ".255.255/32"), "is not a device address");
        refused(() -> insertApproved(admin, otherPrefix(net) + ".1.0/32"), "is not a device address");
        refused(() -> insertApproved(admin, "10.0.1.0/32"), "is not a device address");
        refused(() -> insertApproved(admin, net + ".2.0/24"), "devices_tunnel_address_shape");
        refused(() -> insertApproved(admin, "fd00::1/128"), "");
        // The last address that is not the block's broadcast is a device address.
        insertApproved(admin, net + ".255.254/32");

        // A tenant's block stays put once its devices have addresses.
        refused(() -> owner.sql("UPDATE tenants SET ipv4_block = CAST(:b AS cidr) WHERE id = :t")
                .param("b", otherPrefix(net) + ".0.0/16").param("t", admin.tenantId()).update(), "cannot change");

        // Every tenant's block is a /16 in 100.64.0.0/10, and its IPv6 prefix a /48 in fd00::/8.
        TestAdmin empty = newTenant("No devices yet");
        assertThat(owner.sql("""
                        SELECT ipv4_block <<= '100.64.0.0/10' AND masklen(ipv4_block) = 16
                               AND ipv6_prefix <<= 'fd00::/8' AND masklen(ipv6_prefix) = 48
                        FROM tenants WHERE id = :t""").param("t", empty.tenantId()).query(Boolean.class).single())
                .isTrue();
        for (String wrong : new String[] {"10.0.0.0/16", "100.64.0.0/15", "100.64.1.0/24", "100.128.0.0/16"}) {
            refused(() -> owner.sql("UPDATE tenants SET ipv4_block = CAST(:b AS cidr) WHERE id = :t")
                    .param("b", wrong).param("t", empty.tenantId()).update(), "tenants_ipv4_block_shape");
        }
        for (String wrong : new String[] {"fd00::/47", "fd00:0:0:1::/64", "2001:db8::/48"}) {
            refused(() -> owner.sql("UPDATE tenants SET ipv6_prefix = CAST(:b AS cidr) WHERE id = :t")
                    .param("b", wrong).param("t", empty.tenantId()).update(), "tenants_ipv6_prefix_shape");
        }
        // Before any device has an address, an operator may still move it.
        owner.sql("UPDATE tenants SET ipv4_block = '100.127.0.0/16' WHERE id = :t").param("t", empty.tenantId())
                .update();
    }

    // ---- Helpers -------------------------------------------------------------------------------

    private JsonNode view(TestAdmin admin, TestDevice device) throws Exception {
        return body(admin.session().perform(get("/api/v1/devices/" + device.deviceId)).andExpect(status().isOk()));
    }

    private String address(TestAdmin admin, TestDevice device) throws Exception {
        JsonNode a = view(admin, device).get("tunnelAddress");
        return a.isNull() ? null : a.asString();
    }

    /** The first two numbers of the tenant's block, such as 100.97. */
    private String prefix(TestAdmin admin) {
        String block = owner.sql("SELECT host(ipv4_block) FROM tenants WHERE id = :t").param("t", admin.tenantId())
                .query(String.class).single();
        return block.substring(0, block.length() - ".0.0".length());
    }

    /** Another /16 of 100.64.0.0/10. */
    private static String otherPrefix(String net) {
        int second = Integer.parseInt(net.substring("100.".length()));
        return "100." + (second == 127 ? 64 : second + 1);
    }

    private void connect(TestAdmin admin, TestDevice a, TestDevice b) throws Exception {
        admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", a.deviceId.toString(),
                "deviceBId", b.deviceId.toString()))).andExpect(status().isCreated());
    }

    private void approveRefused(TestAdmin admin, TestDevice device) throws Exception {
        admin.session().perform(post("/api/v1/devices/" + device.deviceId + "/approve"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("tunnel_addresses_exhausted"));
        assertThat(view(admin, device).get("status").asString()).isEqualTo("PENDING");
    }

    /** Moves a revocation back in time, as if it had happened {@code days} days ago. */
    private void revokedDaysAgo(TestDevice device, int days) {
        Instant at = now().minus(Duration.ofDays(days));
        owner.sql("UPDATE devices SET revoked_at = :at WHERE id = :id AND status = 'REVOKED'")
                .param("at", Sql.ts(at)).param("id", device.deviceId).update();
    }

    private void setAddress(UUID device, String address) {
        owner.sql("UPDATE devices SET tunnel_address = CAST(:a AS inet) WHERE id = :id")
                .param("a", address).param("id", device).update();
    }

    /** An approved device made directly in the database, with {@code address} (or none). */
    private void insertApproved(TestAdmin admin, String address) {
        owner.sql("""
                        WITH code AS (
                            INSERT INTO enrollment_codes (tenant_id, code_hash, created_by, created_at, expires_at)
                            VALUES (:t, sha256(convert_to(CAST(gen_random_uuid() AS text), 'UTF8')), :by, now(),
                                    now() + interval '15 min')
                            RETURNING id),
                        -- The code's creation line, as the API writes one (AuditTest checks every code).
                        logged AS (
                            INSERT INTO audit_events (occurred_at, tenant_id, actor_type, actor_id, action, target_type,
                                                      target_id, outcome)
                            SELECT now(), :t, 'ADMIN', :by, 'ENROLLMENT_CODE_CREATED', 'ENROLLMENT_CODE', id, 'SUCCESS'
                            FROM code)
                        INSERT INTO devices (tenant_id, name, status, identity_public_key, identity_key_id,
                                             wireguard_public_key, enrollment_code_id, enrolled_at, decided_at,
                                             decided_by, tunnel_address)
                        SELECT :t, 'direct', 'APPROVED', sha256(convert_to(CAST(gen_random_uuid() AS text), 'UTF8')),
                               substr(encode(sha256(convert_to(CAST(gen_random_uuid() AS text), 'UTF8')), 'hex'), 1, 43),
                               sha256(convert_to(CAST(gen_random_uuid() AS text), 'UTF8')), code.id, now(), now(), :by,
                               CAST(:a AS inet)
                        FROM code""")
                .param("t", admin.tenantId()).param("by", admin.userId()).param("a", address).update();
    }

    /**
     * Gives every address from offset {@code from} to the block's last device address (.255.254) to an
     * approved device made directly in the database: a full block, without 65,000 enrollments.
     */
    private void fillBlock(TestAdmin admin, int from) {
        int made = owner.sql("""
                        WITH codes AS (
                            INSERT INTO enrollment_codes (tenant_id, code_hash, label, created_by, created_at, expires_at)
                            SELECT :t, sha256(convert_to('fill-' || CAST(:t AS text) || '-' || o, 'UTF8')), CAST(o AS text),
                                   :by, now(), now() + interval '15 min'
                            FROM generate_series(:from, 65534) AS o
                            RETURNING id, label),
                        -- Each code with its creation line, as the API writes one (AuditTest checks every code).
                        logged AS (
                            INSERT INTO audit_events (occurred_at, tenant_id, actor_type, actor_id, action, target_type,
                                                      target_id, outcome)
                            SELECT now(), :t, 'ADMIN', :by, 'ENROLLMENT_CODE_CREATED', 'ENROLLMENT_CODE', id, 'SUCCESS'
                            FROM codes)
                        INSERT INTO devices (tenant_id, name, status, identity_public_key, identity_key_id,
                                             wireguard_public_key, enrollment_code_id, enrolled_at, decided_at,
                                             decided_by, tunnel_address)
                        SELECT :t, 'fill-' || label, 'APPROVED',
                               sha256(convert_to('id-' || CAST(:t AS text) || '-' || label, 'UTF8')),
                               substr(encode(sha256(convert_to('kid-' || CAST(:t AS text) || '-' || label, 'UTF8')), 'hex'), 1, 43),
                               sha256(convert_to('wg-' || CAST(:t AS text) || '-' || label, 'UTF8')),
                               id, now(), now(), :by,
                               set_masklen(CAST((SELECT ipv4_block FROM tenants WHERE id = :t) AS inet) + CAST(label AS int), 32)
                        FROM codes""")
                .param("t", admin.tenantId()).param("by", admin.userId()).param("from", from).update();
        assertThat(made).isEqualTo(65534 - from + 1);
    }

    private static void refused(Runnable change, String reason) {
        assertThatThrownBy(change::run).as(reason).isInstanceOf(DataAccessException.class)
                .hasMessageContaining(reason);
    }
}
