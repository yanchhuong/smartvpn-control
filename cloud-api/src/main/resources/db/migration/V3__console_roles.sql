-- Smart VPN, Smart Axus Cloud: console roles and console-user management (D-SVPN-020).
--
-- What changes:
--   1. Four roles inside a tenant: OWNER, ADMIN, AUDITOR and VIEWER. Every existing ADMIN becomes
--      OWNER: each was made by create-tenant as its tenant's first administrator, and OWNER is
--      ADMIN plus managing console users.
--   2. The running API may now add console users to a tenant and change their role and whether they
--      are enabled. It may still not create tenants, delete console users, or change a user's email
--      or tenant.
--   3. The API may insert only the columns listed below. Everything else takes its default, so a
--      user the API creates always starts with a temporary password that must be changed
--      (must_change_password = true), enabled, and without two-step sign-in: the user sets that up
--      themselves at first sign-in. No API can create a user that skips this.
--   4. A tenant always keeps at least one enabled OWNER. A trigger refuses any change that would
--      leave none, even from a faulty API or two administrators acting at the same moment.

-- ---------------------------------------------------------------------------------------------
-- Roles
-- ---------------------------------------------------------------------------------------------

ALTER TABLE admin_users DROP CONSTRAINT admin_users_role_check;
UPDATE admin_users SET role = 'OWNER' WHERE role = 'ADMIN';
ALTER TABLE admin_users
    ADD CONSTRAINT admin_users_role_check CHECK (role IN ('OWNER', 'ADMIN', 'AUDITOR', 'VIEWER'));

-- Who added the user: another console user of the same tenant, or NULL for an operator command.
ALTER TABLE admin_users ADD COLUMN created_by uuid;
ALTER TABLE admin_users
    ADD CONSTRAINT admin_users_created_by_fkey FOREIGN KEY (created_by, tenant_id) REFERENCES admin_users (id, tenant_id);

CREATE INDEX admin_users_tenant ON admin_users (tenant_id, created_at);

-- ---------------------------------------------------------------------------------------------
-- A tenant always keeps an enabled owner
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION admin_users_keep_an_owner() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    -- One change at a time per tenant: without this lock, two owners demoting each other at the
    -- same moment would each still see the other as an owner, and both changes would pass. The
    -- query below runs after the lock is granted, so it sees what the other change committed.
    PERFORM pg_advisory_xact_lock(hashtextextended('smartvpn.tenant-owners.' || OLD.tenant_id::text, 0));
    IF NOT EXISTS (SELECT 1 FROM admin_users WHERE tenant_id = OLD.tenant_id AND role = 'OWNER' AND enabled) THEN
        RAISE EXCEPTION 'admin_users: a tenant must keep at least one enabled owner'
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
-- Rights of the running API
-- ---------------------------------------------------------------------------------------------

-- Add a console user: these columns only. id, must_change_password, enabled, the two-step sign-in
-- columns and session_epoch take their defaults.
GRANT INSERT (tenant_id, email, password_hash, role, created_at, created_by) ON admin_users TO smartvpn_api;
-- Change a console user's role, or disable and enable them. A reset of someone's sign-in uses the
-- columns granted in V1 (password_hash, must_change_password, mfa_*, session_epoch).
GRANT UPDATE (role, enabled) ON admin_users TO smartvpn_api;
