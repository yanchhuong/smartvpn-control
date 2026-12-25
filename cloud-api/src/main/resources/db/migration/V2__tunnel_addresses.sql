-- Smart VPN, Smart Axus Cloud: tunnel addresses and endpoints (D-SVPN-018), Phase 1 Slice 4.
--
-- Rules this migration adds, enforced here whatever the application does:
--   1. Each tenant has an IPv4 block: a /16 inside 100.64.0.0/10, picked at random when the tenant is
--      created. It also has an IPv6 unique local /48 (RFC 4193) with a random 40-bit ID, kept for
--      dual-stack later: no device gets an IPv6 address yet.
--   2. An approved device always has exactly one tunnel address. It is inside its tenant's block and
--      outside the block's first /24, which is kept for Smart VPN's own services, and it is not the
--      block's last address. Pending and rejected devices have none.
--   3. Once a device has an address it never changes. A revoked device keeps it on record.
--   4. No two approved devices of a tenant share an address. Holding a revoked device's address back
--      for 30 days before giving it to another device is the API's rule, because it depends on the
--      API's clock.
--   5. A device's endpoint, where other devices can reach it, is one IP address and one port, or
--      nothing.
--
-- Nothing is removed or rewritten: existing approved devices get an address, in the order they were
-- approved.

CREATE FUNCTION smartvpn_random_ipv4_block() RETURNS cidr
    LANGUAGE sql VOLATILE AS
$$
    SELECT ('100.' || (64 + floor(random() * 64))::int || '.0.0/16')::cidr
$$;

-- 40 random bits from gen_random_uuid(), whose first 12 hex digits are random.
CREATE FUNCTION smartvpn_random_ipv6_prefix() RETURNS cidr
    LANGUAGE sql VOLATILE AS
$$
    SELECT ('fd' || substr(h, 1, 2) || ':' || substr(h, 3, 4) || ':' || substr(h, 7, 4) || '::/48')::cidr
    FROM (SELECT replace(gen_random_uuid()::text, '-', '') AS h) AS random_hex
$$;

-- A volatile default is computed once for every existing row, so existing tenants get their own blocks.
ALTER TABLE tenants
    ADD COLUMN ipv4_block cidr NOT NULL DEFAULT smartvpn_random_ipv4_block()
        CONSTRAINT tenants_ipv4_block_shape CHECK (ipv4_block <<= '100.64.0.0/10' AND masklen(ipv4_block) = 16),
    ADD COLUMN ipv6_prefix cidr NOT NULL DEFAULT smartvpn_random_ipv6_prefix()
        CONSTRAINT tenants_ipv6_prefix_shape CHECK (ipv6_prefix <<= 'fd00::/8' AND masklen(ipv6_prefix) = 48);

ALTER TABLE devices
    ADD COLUMN tunnel_address inet
        CONSTRAINT devices_tunnel_address_shape CHECK (family(tunnel_address) = 4 AND masklen(tunnel_address) = 32),
    ADD COLUMN endpoint_address inet
        CONSTRAINT devices_endpoint_address_shape
            CHECK (masklen(endpoint_address) = CASE family(endpoint_address) WHEN 4 THEN 32 ELSE 128 END),
    ADD COLUMN endpoint_port integer
        CONSTRAINT devices_endpoint_port_range CHECK (endpoint_port BETWEEN 1 AND 65535),
    ADD COLUMN endpoint_updated_at timestamptz,
    ADD CONSTRAINT devices_endpoint_complete CHECK ((endpoint_address IS NULL) = (endpoint_port IS NULL)),
    ADD CONSTRAINT devices_endpoint_only_decided CHECK (status IN ('APPROVED', 'REVOKED') OR endpoint_address IS NULL);

-- Devices approved before this migration: the next free addresses after the reserved /24.
WITH numbered AS (
    SELECT d.id, t.ipv4_block,
           row_number() OVER (PARTITION BY d.tenant_id ORDER BY d.decided_at, d.id) AS n
    FROM devices d JOIN tenants t ON t.id = d.tenant_id
    WHERE d.status = 'APPROVED'
)
UPDATE devices d
SET tunnel_address = set_masklen(numbered.ipv4_block::inet + (255 + numbered.n), 32)
FROM numbered
WHERE d.id = numbered.id;

ALTER TABLE devices
    ADD CONSTRAINT devices_approved_have_address CHECK (status <> 'APPROVED' OR tunnel_address IS NOT NULL),
    ADD CONSTRAINT devices_undecided_have_no_address
        CHECK (status IN ('APPROVED', 'REVOKED') OR tunnel_address IS NULL);

CREATE UNIQUE INDEX devices_one_address ON devices (tenant_id, tunnel_address) WHERE status = 'APPROVED';
CREATE INDEX devices_tunnel_address ON devices (tenant_id, tunnel_address) WHERE tunnel_address IS NOT NULL;

CREATE FUNCTION devices_tunnel_address_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
DECLARE
    block cidr;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.tunnel_address IS NOT NULL
            AND NEW.tunnel_address IS DISTINCT FROM OLD.tunnel_address THEN
        RAISE EXCEPTION 'devices: a tunnel address cannot change once given'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.tunnel_address IS NOT NULL THEN
        SELECT ipv4_block INTO block FROM tenants WHERE id = NEW.tenant_id;
        IF NOT (NEW.tunnel_address << block)
                OR NEW.tunnel_address - block::inet < 256
                OR host(NEW.tunnel_address) = host(broadcast(block)) THEN
            RAISE EXCEPTION 'devices: tunnel address % is not a device address of its tenant''s block %',
                NEW.tunnel_address, block
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER devices_tunnel_address_guard
    BEFORE INSERT OR UPDATE ON devices
    FOR EACH ROW EXECUTE FUNCTION devices_tunnel_address_guard();

-- A tenant's block cannot move once one of its devices has an address: that would renumber devices
-- without anyone deciding it. Moving a tenant is an operator's job, before addresses are given.
CREATE FUNCTION tenants_block_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF (NEW.ipv4_block IS DISTINCT FROM OLD.ipv4_block OR NEW.ipv6_prefix IS DISTINCT FROM OLD.ipv6_prefix)
            AND EXISTS (SELECT 1 FROM devices WHERE tenant_id = OLD.id AND tunnel_address IS NOT NULL) THEN
        RAISE EXCEPTION 'tenants: the address block of a tenant whose devices have addresses cannot change'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER tenants_block_guard
    BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION tenants_block_guard();

-- Every configuration Cloud signs gets the next number, so a device can refuse an older one (T-04).
CREATE SEQUENCE device_config_version AS bigint;

-- Rights of the running API: it gives an address when it approves a device, and records the endpoint
-- a device reports. It cannot change a tenant's block.
GRANT UPDATE (tunnel_address, endpoint_address, endpoint_port, endpoint_updated_at) ON devices TO smartvpn_api;
GRANT USAGE ON SEQUENCE device_config_version TO smartvpn_api;
