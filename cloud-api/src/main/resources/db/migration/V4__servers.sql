-- Smart VPN, Smart Axus Cloud: Local Servers and server codes (D-SVPN-022, D-SVPN-024), Phase 2
-- slice 2.1.
--
-- Rules this migration adds, enforced here whatever the application does:
--   1. An enrollment code has a kind: DEVICE or SERVER. Every existing code is a device code. A code
--      of one kind can never register the other: a device can only point at a DEVICE code and a
--      server only at a SERVER code, and a code's kind cannot change.
--   2. A Local Server has a row of its own, like a device: its tenant, its name, and its Ed25519
--      identity public key. There is no column for a private key. A tenant may have several.
--   3. A server moves only PENDING -> APPROVED or REJECTED, and APPROVED -> REVOKED, as a device
--      does. There is no way back: a replaced server registers again with a new key and a new code.
--   4. Audit records may name a SERVER as the one who acted.
--   5. The running API may register a server, decide on it, revoke it and note when it was last
--      seen. It cannot change a server's key, name or tenant, and cannot delete one.
--
-- Nothing is removed or rewritten.

-- ---------------------------------------------------------------------------------------------
-- Enrollment codes get a kind
-- ---------------------------------------------------------------------------------------------

ALTER TABLE enrollment_codes
    ADD COLUMN kind text NOT NULL DEFAULT 'DEVICE' CONSTRAINT enrollment_codes_kind_check
        CHECK (kind IN ('DEVICE', 'SERVER')),
    ADD CONSTRAINT enrollment_codes_id_tenant_kind UNIQUE (id, tenant_id, kind);

-- A device can only have been enrolled with a device code.
ALTER TABLE devices
    ADD COLUMN enrollment_code_kind text NOT NULL DEFAULT 'DEVICE' CONSTRAINT devices_enrollment_code_kind_check
        CHECK (enrollment_code_kind = 'DEVICE'),
    ADD CONSTRAINT devices_enrollment_code_of_kind FOREIGN KEY (enrollment_code_id, tenant_id, enrollment_code_kind)
        REFERENCES enrollment_codes (id, tenant_id, kind);

-- ---------------------------------------------------------------------------------------------
-- Local Servers: one identity public key each (D-SVPN-024), never a private key
-- ---------------------------------------------------------------------------------------------

CREATE TABLE servers (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             uuid NOT NULL REFERENCES tenants (id),
    name                  text NOT NULL CHECK (length(name) BETWEEN 1 AND 63),
    status                text NOT NULL DEFAULT 'PENDING'
                              CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'REVOKED')),
    -- Ed25519 public key, raw 32 bytes: the server signs its requests with the matching private key.
    identity_public_key   bytea NOT NULL UNIQUE CHECK (length(identity_public_key) = 32),
    -- Base64url SHA-256 of identity_public_key: the key ID the server puts in its requests.
    identity_key_id       text NOT NULL UNIQUE CHECK (length(identity_key_id) = 43),
    enrollment_code_id    uuid NOT NULL UNIQUE,
    enrollment_code_kind  text NOT NULL DEFAULT 'SERVER' CHECK (enrollment_code_kind = 'SERVER'),
    registered_at         timestamptz NOT NULL,
    decided_at            timestamptz,
    decided_by            uuid,
    revoked_at            timestamptz,
    revoked_by            uuid,
    last_seen_at          timestamptz,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (enrollment_code_id, tenant_id, enrollment_code_kind)
        REFERENCES enrollment_codes (id, tenant_id, kind),
    FOREIGN KEY (decided_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    FOREIGN KEY (revoked_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    CHECK ((status = 'PENDING') = (decided_at IS NULL)),
    CHECK ((decided_at IS NULL) = (decided_by IS NULL)),
    CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

CREATE INDEX servers_tenant ON servers (tenant_id, registered_at DESC);

CREATE FUNCTION servers_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id THEN
        RAISE EXCEPTION 'servers: id and tenant_id cannot change'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status <> OLD.status AND NOT (
            (OLD.status = 'PENDING' AND NEW.status IN ('APPROVED', 'REJECTED'))
            OR (OLD.status = 'APPROVED' AND NEW.status = 'REVOKED')) THEN
        RAISE EXCEPTION 'servers: status cannot change from % to %', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER servers_guard
    BEFORE UPDATE ON servers
    FOR EACH ROW EXECUTE FUNCTION servers_guard();

-- The ID of each server-signed request until it expires, so a captured request cannot be sent again.
CREATE TABLE server_request_nonces (
    server_id   uuid NOT NULL REFERENCES servers (id),
    jti         text NOT NULL CHECK (length(jti) BETWEEN 1 AND 64),
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (server_id, jti)
);

CREATE INDEX server_request_nonces_expiry ON server_request_nonces (expires_at);

-- ---------------------------------------------------------------------------------------------
-- Audit: a server can be the actor
-- ---------------------------------------------------------------------------------------------

ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('ADMIN', 'DEVICE', 'SERVER', 'ANONYMOUS', 'OPERATOR', 'SYSTEM'));

-- ---------------------------------------------------------------------------------------------
-- Rights of the running API
-- ---------------------------------------------------------------------------------------------

-- A server's key, name and tenant cannot be changed by the API, and no server row is ever deleted.
-- An enrollment code's kind cannot be changed either: V1 grants UPDATE on three other columns only.
GRANT SELECT, INSERT ON servers TO smartvpn_api;
GRANT UPDATE (status, decided_at, decided_by, revoked_at, revoked_by, last_seen_at) ON servers TO smartvpn_api;
GRANT SELECT, INSERT, DELETE ON server_request_nonces TO smartvpn_api;
