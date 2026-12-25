-- Smart VPN Local Server: baseline schema (Phase 2, slice 2.1 foundation).
--
-- The Local Server is installed by one company on its own server, so nothing here names a tenant.
--
-- Rules this schema enforces by itself, whatever the application does:
--   1. The running API connects as a member of smartvpn_local_api, which gets only the rights listed
--      at the end of this file. It owns nothing and cannot change the schema.
--   2. A local user the API adds always starts with a temporary password that must be changed and
--      without two-step sign-in: the API may fill in only the columns listed below.
--   3. The server always keeps at least one enabled OWNER. A trigger refuses any change that would
--      leave none, even from a faulty API or two owners acting at the same moment.
--   4. audit_events is append-only: no role is granted UPDATE or DELETE, and triggers refuse UPDATE,
--      DELETE and TRUNCATE even for the owner.

-- The group role of the running API. It cannot log in. The migrate step makes the API's login role
-- a member of it, so the rights are written here, in a reviewed migration, and not in code.
-- Not Cloud's smartvpn_api: roles belong to the whole PostgreSQL server, not to one database.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'smartvpn_local_api') THEN
        CREATE ROLE smartvpn_local_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

-- ---------------------------------------------------------------------------------------------
-- Local users: the people who sign in to this Local Server's dashboard (D-SVPN-023)
-- ---------------------------------------------------------------------------------------------

-- A hashed password and a required time-based one-time code. These accounts are the Local Server's
-- own, separate from Cloud's console users, so sign-in works without the Internet. Employees who
-- only use the VPN are not in this table.
CREATE TABLE admin_users (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email                 text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    password_hash         text NOT NULL,
    must_change_password  boolean NOT NULL DEFAULT true,
    role                  text NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'AUDITOR', 'VIEWER')),
    enabled               boolean NOT NULL DEFAULT true,
    -- The one-time-code secret, encrypted by the API with a key that is not in the database.
    mfa_secret            bytea,
    mfa_confirmed_at      timestamptz,
    -- The last time step whose code was accepted, so a code works once.
    mfa_last_step         bigint,
    -- Raised to end every session of this user (password change, sign-in reset).
    session_epoch         integer NOT NULL DEFAULT 0,
    created_at            timestamptz NOT NULL,
    -- Who added the user: another local user, or NULL for an operator command (create-owner).
    created_by            uuid REFERENCES admin_users (id),
    CHECK (mfa_confirmed_at IS NULL OR mfa_secret IS NOT NULL)
);

CREATE INDEX admin_users_created ON admin_users (created_at);

-- The server always keeps an enabled owner.
CREATE FUNCTION admin_users_keep_an_owner() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    -- One change at a time: without this lock, two owners demoting each other at the same moment
    -- would each still see the other as an owner, and both changes would pass. The query below runs
    -- after the lock is granted, so it sees what the other change committed.
    PERFORM pg_advisory_xact_lock(hashtextextended('smartvpn.local-owners', 0));
    IF NOT EXISTS (SELECT 1 FROM admin_users WHERE role = 'OWNER' AND enabled) THEN
        RAISE EXCEPTION 'admin_users: the Local Server must keep at least one enabled owner'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_keep_an_owner';
    END IF;
    RETURN NULL;
END
$$;

-- Fires only when an enabled owner stops being one: demoted, or disabled.
CREATE TRIGGER admin_users_keep_an_owner
    AFTER UPDATE OF role, enabled ON admin_users
    FOR EACH ROW
    WHEN (OLD.role = 'OWNER' AND OLD.enabled AND NOT (NEW.role = 'OWNER' AND NEW.enabled))
    EXECUTE FUNCTION admin_users_keep_an_owner();

-- ---------------------------------------------------------------------------------------------
-- Rate limits
-- ---------------------------------------------------------------------------------------------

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
    actor_type   text NOT NULL CHECK (actor_type IN ('ADMIN', 'ANONYMOUS', 'OPERATOR', 'SYSTEM')),
    actor_id     uuid,
    action       text NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    target_type  text CHECK (length(target_type) BETWEEN 1 AND 32),
    target_id    uuid,
    outcome      text NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE')),
    reason       text CHECK (length(reason) BETWEEN 1 AND 64),
    details      jsonb NOT NULL DEFAULT '{}'
);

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
GRANT USAGE ON SCHEMA public TO smartvpn_local_api;

-- Local users. The API may add a user with these columns only: id, must_change_password, enabled,
-- the two-step sign-in columns and session_epoch take their defaults, so no API can create a user
-- that skips the first-sign-in setup. It may change a user's role and whether they are enabled, and
-- the sign-in columns (own password, two-step setup, a reset by an owner). It may not delete a user
-- or change an email.
GRANT SELECT ON admin_users TO smartvpn_local_api;
GRANT INSERT (email, password_hash, role, created_at, created_by) ON admin_users TO smartvpn_local_api;
GRANT UPDATE (password_hash, must_change_password, mfa_secret, mfa_confirmed_at, mfa_last_step, session_epoch,
              role, enabled)
    ON admin_users TO smartvpn_local_api;

GRANT SELECT, INSERT, UPDATE, DELETE ON rate_limits TO smartvpn_local_api;

-- Append-only: read and add, nothing else.
GRANT SELECT, INSERT ON audit_events TO smartvpn_local_api;
