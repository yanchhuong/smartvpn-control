-- Smart VPN Local Server: the device list from Smart Axus Cloud (D-SVPN-025, D-SVPN-026), Phase 2
-- slice 2.2. Contract: docs/design/local-server-phase-2.md section 4.2.
--
-- Rules this migration adds, enforced here whatever the application does:
--   1. Cloud owns this data. The server stores only what it verified: the newest key set, signed by a
--      built-in root, and the newest complete list, every page signed by Cloud.
--   2. Key set versions only rise. The list's version only rises, until a reset clears it (the next
--      registration may be in another tenant).
--   3. A connection joins two devices of the same list.
--   4. Nothing secret is stored: these are public keys and Cloud's signed statements.
--   5. The running API may add and read key sets; replace the list's content; and update the list's
--      state. It cannot change a key set or a stored device or connection in place.

CREATE TABLE key_sets (
    version     bigint PRIMARY KEY CHECK (version >= 1),
    -- The key set exactly as Cloud sent it: a JWS signed by the root, checked before it was stored.
    jws         text NOT NULL CHECK (length(jws) BETWEEN 1 AND 65536),
    issued_at   timestamptz NOT NULL,
    received_at timestamptz NOT NULL
);

CREATE FUNCTION key_sets_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF EXISTS (SELECT 1 FROM key_sets WHERE version >= NEW.version) THEN
        RAISE EXCEPTION 'key_sets: version % is not newer than the one held', NEW.version
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER key_sets_guard
    BEFORE INSERT ON key_sets
    FOR EACH ROW EXECUTE FUNCTION key_sets_guard();

-- The list's state: exactly one row, made here. version is null while no list is held.
CREATE TABLE device_list (
    id                smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    version           bigint CHECK (version >= 1),
    page_count        integer CHECK (page_count >= 1),
    device_count      integer CHECK (device_count >= 0),
    connection_count  integer CHECK (connection_count >= 0),
    received_at       timestamptz,
    -- Until when the list counts as current: the earliest end of its pages, or later after Cloud
    -- said it was still current (D-SVPN-026: 72 hours).
    current_until     timestamptz,
    -- Since when it has not counted as current; null while it does. Set once, so the audit records
    -- each change once.
    not_current_since timestamptz,
    last_attempt_at   timestamptz,
    last_contact_at   timestamptz,
    -- Why the last attempt failed: a fixed word, never text from Cloud or a user.
    last_error        text CHECK (last_error ~ '^[a-z0-9_]{1,64}$'),
    CHECK ((version IS NULL) = (page_count IS NULL)
        AND (version IS NULL) = (device_count IS NULL)
        AND (version IS NULL) = (connection_count IS NULL)
        AND (version IS NULL) = (received_at IS NULL)
        AND (version IS NULL) = (current_until IS NULL))
);

INSERT INTO device_list (id) VALUES (1);

CREATE FUNCTION device_list_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF NEW.version IS NOT NULL AND OLD.version IS NOT NULL AND NEW.version < OLD.version THEN
        RAISE EXCEPTION 'device_list: version cannot go back from % to %', OLD.version, NEW.version
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER device_list_guard
    BEFORE UPDATE ON device_list
    FOR EACH ROW EXECUTE FUNCTION device_list_guard();

CREATE TABLE device_list_devices (
    id                   uuid PRIMARY KEY,
    name                 text NOT NULL CHECK (length(name) BETWEEN 1 AND 63),
    status               text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'REVOKED')),
    tunnel_address       text CHECK (length(tunnel_address) BETWEEN 7 AND 45),
    endpoint             text CHECK (length(endpoint) BETWEEN 1 AND 255),
    last_seen_at         timestamptz,
    identity_key_id      text NOT NULL CHECK (length(identity_key_id) = 43),
    -- WireGuard's public key, standard Base64 of 32 bytes.
    wireguard_public_key text NOT NULL CHECK (length(wireguard_public_key) = 44)
);

CREATE TABLE device_list_connections (
    id         uuid PRIMARY KEY,
    device_a   uuid NOT NULL REFERENCES device_list_devices (id) ON DELETE CASCADE,
    device_b   uuid NOT NULL REFERENCES device_list_devices (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    CHECK (device_a <> device_b)
);

-- Rights of the running API.
GRANT SELECT, INSERT ON key_sets TO smartvpn_local_api;
GRANT SELECT ON device_list TO smartvpn_local_api;
GRANT UPDATE (version, page_count, device_count, connection_count, received_at, current_until, not_current_since,
              last_attempt_at, last_contact_at, last_error)
    ON device_list TO smartvpn_local_api;
GRANT SELECT, INSERT, DELETE ON device_list_devices TO smartvpn_local_api;
GRANT SELECT, INSERT, DELETE ON device_list_connections TO smartvpn_local_api;
