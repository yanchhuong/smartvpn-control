-- Phase 2 slice 2.2: the device list Local Servers fetch, signed page by page (D-SVPN-025).
-- Design: docs/design/local-server-phase-2.md section 4.2.
--
-- A version is one tenant's device and connection list at one moment, stored already cut into
-- pages, so the same version always means the same content and a page is read without the rest.
-- Cloud keeps the two newest versions of each tenant.

CREATE TABLE server_snapshots (
    tenant_id         uuid NOT NULL REFERENCES tenants (id),
    version           bigint NOT NULL CHECK (version > 0),
    content_sha256    bytea NOT NULL CHECK (length(content_sha256) = 32),
    page_count        integer NOT NULL CHECK (page_count >= 1),
    device_count      integer NOT NULL CHECK (device_count >= 0),
    connection_count  integer NOT NULL CHECK (connection_count >= 0),
    created_at        timestamptz NOT NULL,
    CONSTRAINT server_snapshots_tenant_version PRIMARY KEY (tenant_id, version)
);

-- Each page's devices and connections, as JSON, exactly as they are signed.
CREATE TABLE server_snapshot_pages (
    tenant_id  uuid NOT NULL,
    version    bigint NOT NULL,
    page       integer NOT NULL CHECK (page >= 1),
    content    bytea NOT NULL,
    PRIMARY KEY (tenant_id, version, page),
    FOREIGN KEY (tenant_id, version) REFERENCES server_snapshots (tenant_id, version) ON DELETE CASCADE
);

-- A new version is always higher than the tenant's newest, so a Local Server that keeps only higher
-- versions can never be offered an older list under a new number. A stored version never changes.
CREATE FUNCTION server_snapshots_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'server_snapshots: a stored version cannot change'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM server_snapshots WHERE tenant_id = NEW.tenant_id AND version >= NEW.version) THEN
        RAISE EXCEPTION 'server_snapshots: version % is not higher than the tenant''s newest', NEW.version
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER server_snapshots_guard
    BEFORE INSERT OR UPDATE ON server_snapshots
    FOR EACH ROW EXECUTE FUNCTION server_snapshots_guard();

CREATE FUNCTION server_snapshot_pages_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'server_snapshot_pages: a stored page cannot change'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;

CREATE TRIGGER server_snapshot_pages_guard
    BEFORE UPDATE ON server_snapshot_pages
    FOR EACH ROW EXECUTE FUNCTION server_snapshot_pages_guard();

-- The API adds versions and deletes old ones; it can never change one.
GRANT SELECT, INSERT, DELETE ON server_snapshots TO smartvpn_api;
GRANT SELECT, INSERT, DELETE ON server_snapshot_pages TO smartvpn_api;
