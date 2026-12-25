-- Smart VPN, Smart Axus Cloud: baseline schema (Phase 1 Slice 3).
--
-- Rules this schema enforces by itself, whatever the application does:
--   1. Tenant isolation: every tenant-owned table carries tenant_id, and every reference between two
--      tenant-owned rows is a composite foreign key that includes tenant_id. A row of one tenant
--      cannot point at a row of another.
--   2. The running API connects as a member of smartvpn_api, which gets only the rights listed at
--      the end of this file. It owns nothing and cannot change the schema.
--   3. audit_events is append-only: no role is granted UPDATE or DELETE, and triggers refuse UPDATE,
--      DELETE and TRUNCATE even for the owner.
--   4. A device moves only PENDING -> APPROVED or REJECTED, and APPROVED -> REVOKED. There is no way
--      back: a rejected or revoked device enrolls again as a new device with new keys.
--
-- Private keys have no column anywhere. Only public keys are stored.

-- The group role of the running API. It cannot log in. The migrate step makes the API's login role
-- a member of it, so the rights are written here, in a reviewed migration, and not in code.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'smartvpn_api') THEN
        CREATE ROLE smartvpn_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Tenants and their administrators
-- ---------------------------------------------------------------------------------------------

CREATE TABLE tenants (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    status      text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    created_at  timestamptz NOT NULL
);

-- Administrators of a tenant's Cloud console (D-SVPN-015): a hashed password and a required
-- time-based one-time code. Ordinary VPN users are not in this table.
CREATE TABLE admin_users (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             uuid NOT NULL REFERENCES tenants (id),
    email                 text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    password_hash         text NOT NULL,
    must_change_password  boolean NOT NULL DEFAULT true,
    role                  text NOT NULL CHECK (role IN ('ADMIN', 'VIEWER')),
    enabled               boolean NOT NULL DEFAULT true,
    -- The one-time-code secret, encrypted by the API with a key that is not in the database.
    mfa_secret            bytea,
    mfa_confirmed_at      timestamptz,
    -- The last time step whose code was accepted, so a code works once.
    mfa_last_step         bigint,
    -- Raised to end every session of this user (password change, operator reset).
    session_epoch         integer NOT NULL DEFAULT 0,
    created_at            timestamptz NOT NULL,
    UNIQUE (id, tenant_id),
    CHECK (mfa_confirmed_at IS NULL OR mfa_secret IS NOT NULL)
);

-- ---------------------------------------------------------------------------------------------
-- Enrollment codes: single-use, short-lived, bound to a tenant, stored only as a SHA-256 hash
-- ---------------------------------------------------------------------------------------------

CREATE TABLE enrollment_codes (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    code_hash   bytea NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    label       text CHECK (length(label) BETWEEN 1 AND 100),
    created_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    revoked_at  timestamptz,
    revoked_by  uuid,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (created_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    FOREIGN KEY (revoked_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    CHECK (expires_at > created_at),
    CHECK (used_at IS NULL OR revoked_at IS NULL),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

CREATE INDEX enrollment_codes_tenant ON enrollment_codes (tenant_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Devices: two public keys each (D-SVPN-016), never a private key
-- ---------------------------------------------------------------------------------------------

CREATE TABLE devices (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             uuid NOT NULL REFERENCES tenants (id),
    name                  text NOT NULL CHECK (length(name) BETWEEN 1 AND 63),
    status                text NOT NULL DEFAULT 'PENDING'
                              CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'REVOKED')),
    -- Ed25519 public key, raw 32 bytes: the device signs its requests with the matching private key.
    identity_public_key   bytea NOT NULL UNIQUE CHECK (length(identity_public_key) = 32),
    -- Base64url SHA-256 of identity_public_key: the key ID devices put in their requests.
    identity_key_id       text NOT NULL UNIQUE CHECK (length(identity_key_id) = 43),
    -- WireGuard (X25519) public key, raw 32 bytes: given to the device's approved peers.
    wireguard_public_key  bytea NOT NULL CHECK (length(wireguard_public_key) = 32),
    enrollment_code_id    uuid NOT NULL UNIQUE,
    enrolled_at           timestamptz NOT NULL,
    decided_at            timestamptz,
    decided_by            uuid,
    revoked_at            timestamptz,
    revoked_by            uuid,
    last_seen_at          timestamptz,
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, wireguard_public_key),
    FOREIGN KEY (enrollment_code_id, tenant_id) REFERENCES enrollment_codes (id, tenant_id),
    FOREIGN KEY (decided_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    FOREIGN KEY (revoked_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    CHECK ((status = 'PENDING') = (decided_at IS NULL)),
    CHECK ((decided_at IS NULL) = (decided_by IS NULL)),
    CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

CREATE INDEX devices_tenant ON devices (tenant_id, enrolled_at DESC);

CREATE FUNCTION devices_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id THEN
        RAISE EXCEPTION 'devices: id and tenant_id cannot change'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status <> OLD.status AND NOT (
            (OLD.status = 'PENDING' AND NEW.status IN ('APPROVED', 'REJECTED'))
            OR (OLD.status = 'APPROVED' AND NEW.status = 'REVOKED')) THEN
        RAISE EXCEPTION 'devices: status cannot change from % to %', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER devices_guard
    BEFORE UPDATE ON devices
    FOR EACH ROW EXECUTE FUNCTION devices_guard();

-- ---------------------------------------------------------------------------------------------
-- Connections: an approved VPN relationship between two devices of one tenant. Deny by default:
-- with no connection a device gets no peers. Connections between tenants are a separate, later
-- design (partner relationships) and cannot be expressed in this table.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE connections (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    device_a_id  uuid NOT NULL,
    device_b_id  uuid NOT NULL,
    status       text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REMOVED')),
    created_by   uuid NOT NULL,
    created_at   timestamptz NOT NULL,
    removed_by   uuid,
    removed_at   timestamptz,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (device_a_id, tenant_id) REFERENCES devices (id, tenant_id),
    FOREIGN KEY (device_b_id, tenant_id) REFERENCES devices (id, tenant_id),
    FOREIGN KEY (created_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    FOREIGN KEY (removed_by, tenant_id) REFERENCES admin_users (id, tenant_id),
    -- One row per pair, whichever order it was asked in, and never a device with itself.
    CHECK (device_a_id < device_b_id),
    CHECK ((status = 'REMOVED') = (removed_at IS NOT NULL)),
    CHECK ((removed_at IS NULL) = (removed_by IS NULL))
);

CREATE UNIQUE INDEX connections_one_active ON connections (device_a_id, device_b_id) WHERE status = 'ACTIVE';
CREATE INDEX connections_device_b ON connections (device_b_id) WHERE status = 'ACTIVE';
CREATE INDEX connections_tenant ON connections (tenant_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Replay protection and rate limits
-- ---------------------------------------------------------------------------------------------

-- The ID of every device-signed request, until that request has expired: each works once.
CREATE TABLE device_request_nonces (
    device_id   uuid NOT NULL REFERENCES devices (id),
    jti         text NOT NULL CHECK (length(jti) BETWEEN 1 AND 64),
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (device_id, jti)
);

CREATE INDEX device_request_nonces_expiry ON device_request_nonces (expires_at);

-- Counters of failed attempts. bucket is a SHA-256 hash, so no address or email is stored here.
CREATE TABLE rate_limits (
    bucket        bytea NOT NULL CHECK (length(bucket) = 32),
    window_start  timestamptz NOT NULL,
    hits          integer NOT NULL CHECK (hits > 0),
    PRIMARY KEY (bucket, window_start)
);

CREATE INDEX rate_limits_window ON rate_limits (window_start);

-- ---------------------------------------------------------------------------------------------
-- Audit: append-only
-- ---------------------------------------------------------------------------------------------

CREATE TABLE audit_events (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    occurred_at  timestamptz NOT NULL,
    -- NULL only when no tenant is known, such as an enrollment attempt with an unknown code.
    tenant_id    uuid REFERENCES tenants (id),
    actor_type   text NOT NULL CHECK (actor_type IN ('ADMIN', 'DEVICE', 'ANONYMOUS', 'OPERATOR', 'SYSTEM')),
    actor_id     uuid,
    action       text NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    target_type  text CHECK (length(target_type) BETWEEN 1 AND 32),
    target_id    uuid,
    outcome      text NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE')),
    reason       text CHECK (length(reason) BETWEEN 1 AND 64),
    details      jsonb NOT NULL DEFAULT '{}'
);

CREATE INDEX audit_events_tenant ON audit_events (tenant_id, seq DESC);

CREATE FUNCTION audit_events_append_only() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_events_no_change
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

-- ---------------------------------------------------------------------------------------------
-- Rights of the running API. Anything not listed here is refused by the database.
-- A new table gets no rights until a migration grants them; DatabaseRulesTest lists every table.
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO smartvpn_api;

-- Tenants and administrators are created by the operator commands, not by the API.
GRANT SELECT ON tenants TO smartvpn_api;
GRANT SELECT ON admin_users TO smartvpn_api;
GRANT UPDATE (password_hash, must_change_password, mfa_secret, mfa_confirmed_at, mfa_last_step, session_epoch)
    ON admin_users TO smartvpn_api;

GRANT SELECT, INSERT ON enrollment_codes TO smartvpn_api;
GRANT UPDATE (used_at, revoked_at, revoked_by) ON enrollment_codes TO smartvpn_api;

-- A device's keys, name and tenant cannot be changed by the API, and no device row is ever deleted.
GRANT SELECT, INSERT ON devices TO smartvpn_api;
GRANT UPDATE (status, decided_at, decided_by, revoked_at, revoked_by, last_seen_at) ON devices TO smartvpn_api;

GRANT SELECT, INSERT ON connections TO smartvpn_api;
GRANT UPDATE (status, removed_by, removed_at) ON connections TO smartvpn_api;

GRANT SELECT, INSERT, DELETE ON device_request_nonces TO smartvpn_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON rate_limits TO smartvpn_api;

-- Append-only: read and add, nothing else.
GRANT SELECT, INSERT ON audit_events TO smartvpn_api;
