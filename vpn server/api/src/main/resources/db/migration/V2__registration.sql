-- Smart VPN Local Server: this server's registration with Smart Axus Cloud (D-SVPN-024), Phase 2
-- slice 2.1.
--
-- Rules this migration adds, enforced here whatever the application does:
--   1. At most one registration is current. A registration ends only by a reset, which is allowed
--      only after Cloud rejected or revoked the server; the row stays, as a record.
--   2. A registration's status moves only as Cloud's does: PENDING -> APPROVED, REJECTED or
--      REVOKED, and APPROVED -> REVOKED. Its server, tenant, name and key ID never change.
--   3. Nothing secret is stored: no code, proof, token or key. The private key lives in its own
--      file, outside the database (IdentityKey).
--   4. The running API may add a registration, record what Cloud said, and reset it. It cannot
--      change who registered, which server it is, or delete a row.

CREATE TABLE registrations (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Cloud's SERVER_ID and TENANT_ID for this server.
    server_id         uuid NOT NULL UNIQUE,
    tenant_id         uuid NOT NULL,
    server_name       text NOT NULL CHECK (length(server_name) BETWEEN 1 AND 63),
    -- The ID of the identity public key this registration used (Base64url SHA-256).
    identity_key_id   text NOT NULL UNIQUE CHECK (length(identity_key_id) = 43),
    cloud_url         text NOT NULL CHECK (length(cloud_url) BETWEEN 1 AND 255),
    status            text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'REVOKED')),
    registered_at     timestamptz NOT NULL,
    registered_by     uuid NOT NULL REFERENCES admin_users (id),
    status_changed_at timestamptz NOT NULL,
    -- The last time this server asked Cloud, and the last time Cloud answered.
    last_attempt_at   timestamptz,
    last_contact_at   timestamptz,
    -- Why the last attempt failed: a fixed word, never anything Cloud or a user typed freely.
    last_error        text CHECK (last_error ~ '^[a-z0-9_]{1,64}$'),
    reset_at          timestamptz,
    reset_by          uuid REFERENCES admin_users (id),
    CHECK ((reset_at IS NULL) = (reset_by IS NULL)),
    CHECK (reset_at IS NULL OR status IN ('REJECTED', 'REVOKED'))
);

CREATE UNIQUE INDEX registrations_one_current ON registrations ((true)) WHERE reset_at IS NULL;

CREATE FUNCTION registrations_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF OLD.reset_at IS NOT NULL THEN
        RAISE EXCEPTION 'registrations: a reset registration cannot change'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status <> OLD.status AND NOT (
            (OLD.status = 'PENDING' AND NEW.status IN ('APPROVED', 'REJECTED', 'REVOKED'))
            OR (OLD.status = 'APPROVED' AND NEW.status = 'REVOKED')) THEN
        RAISE EXCEPTION 'registrations: status cannot change from % to %', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER registrations_guard
    BEFORE UPDATE ON registrations
    FOR EACH ROW EXECUTE FUNCTION registrations_guard();

-- Rights of the running API.
GRANT SELECT, INSERT ON registrations TO smartvpn_local_api;
GRANT UPDATE (status, status_changed_at, last_attempt_at, last_contact_at, last_error, reset_at, reset_by)
    ON registrations TO smartvpn_local_api;
