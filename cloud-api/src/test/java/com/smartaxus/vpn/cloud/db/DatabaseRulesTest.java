package com.smartaxus.vpn.cloud.db;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.smartaxus.vpn.cloud.operator.Provisioning;
import com.smartaxus.vpn.cloud.support.TestDatabase;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * What the database enforces by itself, whatever the application does. These tests talk to
 * PostgreSQL directly, as the API's limited role and as the schema owner.
 */
class DatabaseRulesTest {

    /** PostgreSQL's "permission denied" (also raised by the append-only trigger). */
    private static final String DENIED = "42501";
    private static final String FOREIGN_KEY = "23503";
    private static final String CHECK = "23514";

    private static JdbcClient owner;
    private static UUID tenantA;
    private static UUID adminA;
    private static UUID tenantB;
    private static UUID adminB;

    @BeforeAll
    static void tenants() throws SQLException {
        owner = TestDatabase.owner();
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.Created a = Provisioning.createTenant(c, "Rules A", unique() + "@a.example.test",
                    Provisioning.temporaryPassword(), Instant.now());
            Provisioning.Created b = Provisioning.createTenant(c, "Rules B", unique() + "@b.example.test",
                    Provisioning.temporaryPassword(), Instant.now());
            tenantA = a.tenantId();
            adminA = a.adminId();
            tenantB = b.tenantId();
            adminB = b.adminId();
        }
    }

    // ---- The API's role ------------------------------------------------------------------------

    @Test
    void apiRoleIsNotPrivilegedAndOwnsNothing() throws SQLException {
        try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement();
                ResultSet rs = st.executeQuery("""
                        SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
                               (SELECT count(*) FROM pg_class k WHERE k.relowner = r.oid) AS owned
                        FROM pg_roles r WHERE r.rolname = current_user""")) {
            assertThat(rs.next()).isTrue();
            assertThat(rs.getBoolean("rolsuper")).isFalse();
            assertThat(rs.getBoolean("rolcreaterole")).isFalse();
            assertThat(rs.getBoolean("rolcreatedb")).isFalse();
            assertThat(rs.getBoolean("rolreplication")).isFalse();
            assertThat(rs.getBoolean("rolbypassrls")).isFalse();
            assertThat(rs.getInt("owned")).isZero();
        }
    }

    @Test
    void apiRoleCannotChangeTheSchema() {
        assertDenied("CREATE TABLE sneaky (id int)");
        assertDenied("DROP TABLE devices");
        assertDenied("ALTER TABLE devices ADD COLUMN private_key bytea");
        assertDenied("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change");
        assertDenied("DROP TRIGGER devices_guard ON devices");
        assertDenied("CREATE ROLE sneaky_role");
        assertDenied("DELETE FROM flyway_schema_history");
    }

    @Test
    void apiRoleCannotCreateTenantsOrMoveOrDeleteConsoleUsers() {
        assertDenied("INSERT INTO tenants (name, created_at) VALUES ('x', now())");
        assertDenied("UPDATE tenants SET status = 'ACTIVE'");
        assertDenied("DELETE FROM tenants");
        assertDenied("UPDATE admin_users SET tenant_id = '" + tenantB + "'");
        assertDenied("UPDATE admin_users SET email = 'x@example.test'");
        assertDenied("UPDATE admin_users SET created_by = NULL");
        assertDenied("DELETE FROM admin_users");
    }

    /**
     * D-SVPN-020: the API may add a console user, but only one who must replace a temporary password
     * and set up two-step sign-in. The columns that could skip this are not the API's to fill in.
     */
    @Test
    void apiRoleCanOnlyAddConsoleUsersWhoMustFinishSetup() throws SQLException {
        String columns = "tenant_id, email, password_hash, role, created_at";
        String values = "'" + tenantA + "', '%s', '{bcrypt}x', 'ADMIN', now()";
        assertDenied("INSERT INTO admin_users (" + columns + ", must_change_password) VALUES ("
                + values.formatted(unique() + "@a.example.test") + ", false)");
        assertDenied("INSERT INTO admin_users (" + columns + ", mfa_secret, mfa_confirmed_at) VALUES ("
                + values.formatted(unique() + "@a.example.test") + ", '\\x00', now())");
        assertDenied("INSERT INTO admin_users (" + columns + ", enabled) VALUES ("
                + values.formatted(unique() + "@a.example.test") + ", true)");
        assertDenied("INSERT INTO admin_users (" + columns + ", session_epoch) VALUES ("
                + values.formatted(unique() + "@a.example.test") + ", 5)");
        assertDenied("INSERT INTO admin_users (id, " + columns + ") VALUES ('" + UUID.randomUUID() + "', "
                + values.formatted(unique() + "@a.example.test") + ")");

        // With the allowed columns: a user who starts with the setup to do.
        String email = unique() + "@a.example.test";
        try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement()) {
            st.execute("INSERT INTO admin_users (" + columns + ", created_by) VALUES (" + values.formatted(email)
                    + ", '" + adminA + "')");
        }
        assertThat(owner.sql("""
                        SELECT must_change_password AND enabled AND mfa_secret IS NULL AND mfa_confirmed_at IS NULL
                               AND session_epoch = 0
                        FROM admin_users WHERE email = :e""")
                .param("e", email).query(Boolean.class).single()).isTrue();
        // Created by a user of another tenant: refused by the tenant-bound reference.
        assertState(FOREIGN_KEY, () -> owner.sql("INSERT INTO admin_users (" + columns + ", created_by) VALUES ("
                + values.formatted(unique() + "@a.example.test") + ", '" + adminB + "')").update());
        // A role that does not exist.
        assertState(CHECK, () -> owner.sql("INSERT INTO admin_users (" + columns + ") VALUES ("
                + values.formatted(unique() + "@a.example.test").replace("'ADMIN'", "'ROOT'") + ")").update());
    }

    // ---- A tenant always keeps an enabled owner ------------------------------------------------

    @Test
    void theOnlyOwnerCannotBeDemotedOrDisabledEvenByTheSchemaOwner() throws SQLException {
        UUID tenant;
        UUID first;
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.Created created = Provisioning.createTenant(c, "Owners", unique() + "@o.example.test",
                    Provisioning.temporaryPassword(), Instant.now());
            tenant = created.tenantId();
            first = created.adminId();
        }
        assertThat(roleOf(first)).isEqualTo("OWNER");
        assertState(CHECK, () -> asApi("UPDATE admin_users SET role = 'ADMIN' WHERE id = '" + first + "'"));
        assertState(CHECK, () -> asApi("UPDATE admin_users SET enabled = false WHERE id = '" + first + "'"));
        assertState(CHECK, () -> owner.sql("UPDATE admin_users SET role = 'VIEWER' WHERE id = :id")
                .param("id", first).update());
        // Another owner: now either one may go, but not both.
        UUID second = consoleUser(tenant, "OWNER");
        asApi("UPDATE admin_users SET role = 'ADMIN' WHERE id = '" + first + "'");
        assertState(CHECK, () -> asApi("UPDATE admin_users SET enabled = false WHERE id = '" + second + "'"));
        // Changes that keep an owner are not touched: promoting, and changing a non-owner.
        asApi("UPDATE admin_users SET role = 'AUDITOR' WHERE id = '" + first + "'");
        asApi("UPDATE admin_users SET enabled = false WHERE id = '" + first + "'");
        asApi("UPDATE admin_users SET enabled = true, role = 'OWNER' WHERE id = '" + first + "'");
        asApi("UPDATE admin_users SET enabled = false WHERE id = '" + second + "'");
        assertThat(owner.sql("SELECT count(*) FROM admin_users WHERE tenant_id = :t AND role = 'OWNER' AND enabled")
                .param("t", tenant).query(Long.class).single()).isEqualTo(1);
    }

    /** Two owners demoting each other at the same moment: one change waits for the other, then fails. */
    @Test
    void twoOwnersCannotRemoveEachOtherAtTheSameTime() throws Exception {
        UUID tenant;
        UUID one;
        try (Connection c = TestDatabase.ownerConnection()) {
            Provisioning.Created created = Provisioning.createTenant(c, "Owners race", unique() + "@r.example.test",
                    Provisioning.temporaryPassword(), Instant.now());
            tenant = created.tenantId();
            one = created.adminId();
        }
        UUID two = consoleUser(tenant, "OWNER");
        try (Connection first = TestDatabase.apiConnection(); Connection second = TestDatabase.apiConnection()) {
            first.setAutoCommit(false);
            second.setAutoCommit(false);
            try (Statement st = first.createStatement()) {
                st.executeUpdate("UPDATE admin_users SET role = 'ADMIN' WHERE id = '" + one + "'");
            }
            // The second change starts while the first is not yet committed; it has to wait.
            var pool = java.util.concurrent.Executors.newSingleThreadExecutor();
            try {
                var secondChange = pool.submit(() -> {
                    try (Statement st = second.createStatement()) {
                        st.executeUpdate("UPDATE admin_users SET role = 'ADMIN' WHERE id = '" + two + "'");
                        second.commit();
                        return "committed";
                    } catch (SQLException e) {
                        second.rollback();
                        return e.getSQLState();
                    }
                });
                Thread.sleep(500);
                assertThat(secondChange.isDone()).as("the second change waits for the first").isFalse();
                first.commit();
                assertThat(secondChange.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(CHECK);
            } finally {
                pool.shutdownNow();
            }
        }
        assertThat(roleOf(one)).isEqualTo("ADMIN");
        assertThat(roleOf(two)).isEqualTo("OWNER");
    }

    /** A database made by the first release, upgraded: its administrators keep everything and become owners. */
    @Test
    void upgradingMakesEveryExistingAdministratorAnOwner() throws SQLException {
        String name = "upgrade_" + TestDatabase.randomHex(6);
        owner.sql("CREATE DATABASE " + name).update();
        String url = TestDatabase.jdbcUrl().replaceFirst("/[^/?]+(\\?|$)", "/" + name + "$1");
        try {
            org.flywaydb.core.Flyway.configure().dataSource(url, TestDatabase.OWNER, "")
                    .locations(DatabaseMigrator.MIGRATIONS).table(DatabaseMigrator.HISTORY_TABLE).target("1").load()
                    .migrate();
            JdbcClient old = JdbcClient.create(new DriverManagerDataSource(url, TestDatabase.OWNER, ""));
            UUID tenant = old.sql("INSERT INTO tenants (name, created_at) VALUES ('Old', now()) RETURNING id")
                    .query(UUID.class).single();
            for (String role : new String[] {"ADMIN", "ADMIN", "VIEWER"}) {
                old.sql("""
                                INSERT INTO admin_users (tenant_id, email, password_hash, role, created_at)
                                VALUES (:t, :e, '{bcrypt}x', :r, now())""")
                        .param("t", tenant).param("e", unique() + "@old.example.test").param("r", role).update();
            }

            org.flywaydb.core.Flyway.configure().dataSource(url, TestDatabase.OWNER, "")
                    .locations(DatabaseMigrator.MIGRATIONS).table(DatabaseMigrator.HISTORY_TABLE).load().migrate();
            assertThat(old.sql("SELECT role FROM admin_users ORDER BY role").query(String.class).list())
                    .containsExactly("OWNER", "OWNER", "VIEWER");
            assertThat(old.sql("SELECT count(*) FROM admin_users WHERE created_by IS NOT NULL").query(Long.class)
                    .single()).isZero();
        } finally {
            owner.sql("DROP DATABASE " + name + " WITH (FORCE)").update();
        }
    }

    @Test
    void apiRoleCannotChangeADevicesKeysNameOrTenantOrDeleteIt() {
        assertDenied("UPDATE devices SET identity_public_key = decode(repeat('01', 32), 'hex')");
        assertDenied("UPDATE devices SET identity_key_id = repeat('a', 43)");
        assertDenied("UPDATE devices SET wireguard_public_key = decode(repeat('01', 32), 'hex')");
        assertDenied("UPDATE devices SET tenant_id = '" + tenantB + "'");
        assertDenied("UPDATE devices SET name = 'renamed'");
        assertDenied("DELETE FROM devices");
        assertDenied("DELETE FROM enrollment_codes");
        assertDenied("UPDATE enrollment_codes SET expires_at = now() + interval '1 year'");
        assertDenied("UPDATE enrollment_codes SET tenant_id = '" + tenantB + "'");
        assertDenied("DELETE FROM connections");
    }

    @Test
    void apiRoleCannotChangeAServersKeyNameOrTenantOrACodesKind() {
        assertDenied("UPDATE servers SET identity_public_key = decode(repeat('01', 32), 'hex')");
        assertDenied("UPDATE servers SET identity_key_id = repeat('a', 43)");
        assertDenied("UPDATE servers SET tenant_id = '" + tenantB + "'");
        assertDenied("UPDATE servers SET name = 'renamed'");
        assertDenied("UPDATE servers SET enrollment_code_id = gen_random_uuid()");
        assertDenied("DELETE FROM servers");
        assertDenied("UPDATE enrollment_codes SET kind = 'SERVER'");
    }

    /** V4: a code registers only its own kind, in its own tenant, and a server's status only moves forward. */
    @Test
    void aServerCodeRegistersOnlyAServerAndAServerOnlyMovesForward() {
        UUID serverCode = owner.sql("""
                        INSERT INTO enrollment_codes (tenant_id, code_hash, kind, created_by, created_at, expires_at)
                        VALUES (:t, sha256(gen_random_uuid()::text::bytea), 'SERVER', :by, now(),
                                now() + interval '15 min')
                        RETURNING id""")
                .param("t", tenantA).param("by", adminA).query(UUID.class).single();
        // A device with a server code, and a server with a device code or another tenant's code.
        assertState(FOREIGN_KEY, () -> insertDevice(tenantA, serverCode));
        assertState(FOREIGN_KEY, () -> insertServer(tenantA, code(tenantA, adminA)));
        assertState(FOREIGN_KEY, () -> insertServer(tenantB, serverCode));
        UUID server = insertServer(tenantA, serverCode);
        // One code, one server.
        assertThatThrownBy(() -> insertServer(tenantA, serverCode)).hasMessageContaining("duplicate key");

        assertState(CHECK, () -> owner.sql("UPDATE servers SET status = 'REVOKED', revoked_at = now(), revoked_by = :by "
                + "WHERE id = :id").param("by", adminA).param("id", server).update());
        owner.sql("UPDATE servers SET status = 'APPROVED', decided_at = now(), decided_by = :by WHERE id = :id")
                .param("by", adminA).param("id", server).update();
        assertState(CHECK, () -> owner.sql("UPDATE servers SET status = 'PENDING', decided_at = NULL, "
                + "decided_by = NULL WHERE id = :id").param("id", server).update());
        // Decided by another tenant's administrator: refused by the tenant-bound reference.
        assertState(FOREIGN_KEY, () -> owner.sql("UPDATE servers SET status = 'REVOKED', revoked_at = now(), "
                + "revoked_by = :by WHERE id = :id").param("by", adminB).param("id", server).update());
        assertThatThrownBy(() -> owner.sql("UPDATE servers SET tenant_id = :t WHERE id = :id")
                .param("t", tenantB).param("id", server).update()).hasMessageContaining("cannot change");
        // Audit lines may name a server as the actor.
        owner.sql("INSERT INTO audit_events (occurred_at, tenant_id, actor_type, actor_id, action, outcome) "
                + "VALUES (now(), :t, 'SERVER', :id, 'SERVER_REGISTRATION_REQUESTED', 'SUCCESS')")
                .param("t", tenantA).param("id", server).update();
    }

    /**
     * V5: a tenant's snapshot versions only rise, and a stored version or page never changes, even for
     * the schema owner. The API may add and delete them, never change them.
     */
    @Test
    void aSnapshotVersionOnlyRisesAndNeverChanges() {
        insertSnapshot(tenantA, 100);
        // Not higher than the newest: the same, or lower.
        assertState(CHECK, () -> insertSnapshot(tenantA, 100));
        assertState(CHECK, () -> insertSnapshot(tenantA, 99));
        // Another tenant's versions are its own.
        insertSnapshot(tenantB, 50);
        insertSnapshot(tenantA, 101);
        owner.sql("INSERT INTO server_snapshot_pages (tenant_id, version, page, content) VALUES (:t, 101, 1, '\\x7b7d')")
                .param("t", tenantA).update();
        // A page needs its version.
        assertState(FOREIGN_KEY, () -> owner.sql("INSERT INTO server_snapshot_pages (tenant_id, version, page, "
                + "content) VALUES (:t, 7, 1, '\\x7b7d')").param("t", tenantA).update());
        assertThatThrownBy(() -> owner.sql("UPDATE server_snapshots SET version = 1 WHERE tenant_id = :t")
                .param("t", tenantA).update()).hasMessageContaining("cannot change");
        assertThatThrownBy(() -> owner.sql("UPDATE server_snapshots SET content_sha256 = decode(repeat('00', 32), "
                + "'hex') WHERE tenant_id = :t").param("t", tenantA).update()).hasMessageContaining("cannot change");
        assertThatThrownBy(() -> owner.sql("UPDATE server_snapshot_pages SET content = '\\x5b5d' WHERE tenant_id = :t")
                .param("t", tenantA).update()).hasMessageContaining("cannot change");
        assertDenied("UPDATE server_snapshots SET page_count = 2");
        assertDenied("UPDATE server_snapshot_pages SET page = 2");
        // Deleting a version deletes its pages.
        owner.sql("DELETE FROM server_snapshots WHERE tenant_id = :t AND version = 101").param("t", tenantA).update();
        assertThat(owner.sql("SELECT count(*) FROM server_snapshot_pages WHERE tenant_id = :t").param("t", tenantA)
                .query(Long.class).single()).isZero();
    }

    private void insertSnapshot(UUID tenant, long version) {
        owner.sql("""
                        INSERT INTO server_snapshots (tenant_id, version, content_sha256, page_count, device_count,
                                                      connection_count, created_at)
                        VALUES (:t, :v, sha256(CAST(:v AS text)::bytea), 1, 0, 0, now())""")
                .param("t", tenant).param("v", version).update();
    }

    /** Every table and exactly what the API may do with it. A new table must be added here. */
    @Test
    void everyTableHasExactlyTheListedRights() {
        // admin_users: INSERT and UPDATE of listed columns only, checked below.
        Map<String, String> expected = new TreeMap<>(Map.ofEntries(
                Map.entry("admin_users", "SELECT"),
                Map.entry("audit_events", "INSERT,SELECT"),
                Map.entry("connections", "INSERT,SELECT"),
                Map.entry("device_request_nonces", "DELETE,INSERT,SELECT"),
                Map.entry("devices", "INSERT,SELECT"),
                Map.entry("enrollment_codes", "INSERT,SELECT"),
                Map.entry("flyway_schema_history", "SELECT"),
                Map.entry("rate_limits", "DELETE,INSERT,SELECT,UPDATE"),
                Map.entry("server_request_nonces", "DELETE,INSERT,SELECT"),
                Map.entry("server_snapshot_pages", "DELETE,INSERT,SELECT"),
                Map.entry("server_snapshots", "DELETE,INSERT,SELECT"),
                Map.entry("servers", "INSERT,SELECT"),
                Map.entry("tenants", "SELECT")));
        Map<String, String> actual = new TreeMap<>();
        owner.sql("""
                        SELECT c.relname AS name,
                               coalesce((SELECT string_agg(p, ',' ORDER BY p)
                                         FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',
                                                           'REFERENCES','TRIGGER']) AS p
                                         WHERE has_table_privilege('smartvpn_api', c.oid, p)), '') AS rights
                        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                        """)
                .query((rs, n) -> actual.put(rs.getString("name"), rs.getString("rights"))).list();
        assertThat(actual).isEqualTo(expected);

        // Column rights: the only columns the API may update.
        Map<String, String> columns = new TreeMap<>();
        owner.sql("""
                        SELECT table_name, string_agg(column_name, ',' ORDER BY column_name) AS cols
                        FROM information_schema.column_privileges
                        WHERE grantee = 'smartvpn_api' AND privilege_type = 'UPDATE' AND table_schema = 'public'
                          AND table_name <> 'rate_limits'
                        GROUP BY table_name
                        """)
                .query((rs, n) -> columns.put(rs.getString("table_name"), rs.getString("cols"))).list();
        assertThat(columns).isEqualTo(new TreeMap<>(Map.of(
                "admin_users", "enabled,mfa_confirmed_at,mfa_last_step,mfa_secret,must_change_password,"
                        + "password_hash,role,session_epoch",
                "connections", "removed_at,removed_by,status",
                "devices", "decided_at,decided_by,endpoint_address,endpoint_port,endpoint_updated_at,"
                        + "last_seen_at,revoked_at,revoked_by,status,tunnel_address",
                "enrollment_codes", "revoked_at,revoked_by,used_at",
                "servers", "decided_at,decided_by,last_seen_at,revoked_at,revoked_by,status")));

        // Sequences: the API may take the next configuration number (D-SVPN-019), never set one back.
        Map<String, String> sequences = new TreeMap<>();
        owner.sql("""
                        SELECT c.relname AS name,
                               coalesce((SELECT string_agg(p, ',' ORDER BY p)
                                         FROM unnest(ARRAY['SELECT','UPDATE','USAGE']) AS p
                                         WHERE has_sequence_privilege('smartvpn_api', c.oid, p)), '') AS rights
                        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'public' AND c.relkind = 'S'
                        """)
                .query((rs, n) -> sequences.put(rs.getString("name"), rs.getString("rights"))).list();
        assertThat(sequences).isEqualTo(new TreeMap<>(Map.of(
                "audit_events_seq_seq", "",
                "device_config_version", "USAGE")));

        // The only columns the API may fill in when it adds a console user (D-SVPN-020).
        assertThat(owner.sql("""
                        SELECT string_agg(column_name, ',' ORDER BY column_name)
                        FROM information_schema.column_privileges
                        WHERE grantee = 'smartvpn_api' AND privilege_type = 'INSERT' AND table_schema = 'public'
                          AND table_name = 'admin_users'
                        """).query(String.class).single())
                .isEqualTo("created_at,created_by,email,password_hash,role,tenant_id");
    }

    @Test
    void noTableHasAColumnForAPrivateKey() {
        assertThat(owner.sql("""
                        SELECT table_name || '.' || column_name FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND (column_name ILIKE '%private%' OR column_name ILIKE '%secret_key%')
                        """).query(String.class).list()).isEmpty();
    }

    // ---- Audit: append-only --------------------------------------------------------------------

    @Test
    void auditLogCannotBeChangedByTheApiRole() throws SQLException {
        try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement()) {
            // It can add and read.
            st.execute("INSERT INTO audit_events (occurred_at, actor_type, action, outcome) "
                    + "VALUES (now(), 'SYSTEM', 'RULES_TEST', 'SUCCESS')");
            try (ResultSet rs = st.executeQuery("SELECT count(*) FROM audit_events WHERE action = 'RULES_TEST'")) {
                rs.next();
                assertThat(rs.getInt(1)).isPositive();
            }
        }
        assertDenied("UPDATE audit_events SET outcome = 'FAILURE'");
        assertDenied("DELETE FROM audit_events");
        assertDenied("TRUNCATE audit_events");
    }

    @Test
    void auditLogCannotBeChangedEvenByTheOwner() {
        owner.sql("INSERT INTO audit_events (occurred_at, actor_type, action, outcome) "
                + "VALUES (now(), 'SYSTEM', 'RULES_TEST', 'SUCCESS')").update();
        long before = owner.sql("SELECT count(*) FROM audit_events").query(Long.class).single();
        assertState(DENIED, () -> owner.sql("UPDATE audit_events SET outcome = 'FAILURE'").update());
        assertState(DENIED, () -> owner.sql("DELETE FROM audit_events").update());
        assertState(DENIED, () -> owner.sql("TRUNCATE audit_events").update());
        assertThat(owner.sql("SELECT count(*) FROM audit_events").query(Long.class).single()).isEqualTo(before);
    }

    // ---- Devices: the state machine ------------------------------------------------------------

    @Test
    void aDeviceOnlyMovesForward() {
        UUID pending = device(tenantA, adminA);
        assertState(CHECK, () -> setStatus(pending, "REVOKED", adminA)); // never approved
        setStatus(pending, "APPROVED", adminA);
        assertState(CHECK, () -> setStatus(pending, "PENDING", adminA));
        assertState(CHECK, () -> setStatus(pending, "REJECTED", adminA));
        setStatus(pending, "REVOKED", adminA);
        assertState(CHECK, () -> setStatus(pending, "APPROVED", adminA)); // no way back from revoked
        assertState(CHECK, () -> setStatus(pending, "PENDING", adminA));

        UUID rejected = device(tenantA, adminA);
        setStatus(rejected, "REJECTED", adminA);
        assertState(CHECK, () -> setStatus(rejected, "APPROVED", adminA)); // no way back from rejected
        assertState(CHECK, () -> setStatus(rejected, "REVOKED", adminA));
    }

    @Test
    void aDeviceCannotMoveToAnotherTenant() {
        UUID id = device(tenantA, adminA);
        assertThatThrownBy(() -> owner.sql("UPDATE devices SET tenant_id = :t WHERE id = :id")
                .param("t", tenantB).param("id", id).update()).hasMessageContaining("cannot change");
    }

    // ---- Tenant isolation in the schema --------------------------------------------------------

    @Test
    void aRowCannotPointIntoAnotherTenant() {
        UUID codeA = code(tenantA, adminA);
        // A device of tenant B enrolled with tenant A's code.
        assertState(FOREIGN_KEY, () -> insertDevice(tenantB, codeA));
        // An enrollment code of tenant B created by tenant A's administrator.
        assertState(FOREIGN_KEY, () -> code(tenantB, adminA));
        // A device of tenant A decided by tenant B's administrator.
        UUID deviceA = device(tenantA, adminA);
        assertState(FOREIGN_KEY, () -> setStatus(deviceA, "APPROVED", adminB));
        // A connection between devices of two tenants, in either tenant.
        UUID deviceB = device(tenantB, adminB);
        setStatus(deviceA, "APPROVED", adminA);
        setStatus(deviceB, "APPROVED", adminB);
        assertState(FOREIGN_KEY, () -> connection(tenantA, adminA, deviceA, deviceB));
        assertState(FOREIGN_KEY, () -> connection(tenantB, adminB, deviceA, deviceB));
    }

    // ---- The migrate step ----------------------------------------------------------------------

    @Test
    void migrateRefusesAPrivilegedOrSharedApiRole() {
        String url = TestDatabase.jdbcUrl();
        String password = TestDatabase.randomHex(16);
        // The owner itself.
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                TestDatabase.OWNER, password))).hasMessageContaining("must not be the schema owner");
        // A role that may create roles.
        owner.sql("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rules_privileged') THEN "
                + "CREATE ROLE rules_privileged LOGIN CREATEROLE; END IF; END $$").update();
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                "rules_privileged", password))).hasMessageContaining("may create roles")
                .hasMessageContaining("Nothing was changed");
        assertThat(owner.sql("SELECT pg_has_role('rules_privileged', 'smartvpn_api', 'MEMBER')")
                .query(Boolean.class).single()).isFalse();
        // A short password, and a name that is not a plain identifier.
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                "some_role", "short"))).hasMessageContaining("at least 16");
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                "x\"; DROP TABLE devices; --", password))).hasMessageContaining("name must be");
    }

    @Test
    void migrateTwiceChangesNothing() {
        DatabaseMigrator.Result again = DatabaseMigrator.migrate(new DatabaseMigrator.Settings(TestDatabase.jdbcUrl(),
                TestDatabase.OWNER, "", TestDatabase.API_ROLE, TestDatabase.apiPassword()));
        assertThat(again.migrationsApplied()).isZero();
        assertThat(again.apiRoleCreated()).isFalse();
        assertThat(DatabaseStartupCheck.expectedVersion()).isEqualTo(Integer.parseInt(again.schemaVersion() == null
                ? owner.sql("SELECT max(version::integer)::text FROM flyway_schema_history").query(String.class)
                        .single()
                : again.schemaVersion()));
    }

    // ---- The API's check at startup ------------------------------------------------------------

    @Test
    void theApiRefusesToStartAsAPrivilegedRole() {
        JdbcClient api = JdbcClient.create(new DriverManagerDataSource(TestDatabase.jdbcUrl(),
                TestDatabase.API_ROLE, TestDatabase.apiPassword()));
        new DatabaseStartupCheck(api).afterPropertiesSet(); // the limited role passes

        assertThatThrownBy(() -> new DatabaseStartupCheck(owner).afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("is a superuser")
                .hasMessageContaining("owns tables");
    }

    @Test
    void theApiRefusesToStartOnASchemaItWasNotBuiltFor() {
        JdbcClient api = JdbcClient.create(new DriverManagerDataSource(TestDatabase.jdbcUrl(),
                TestDatabase.API_ROLE, TestDatabase.apiPassword()));
        // A migration this build does not know, as a newer release would leave behind.
        owner.sql("""
                INSERT INTO flyway_schema_history (installed_rank, version, description, type, script, installed_by,
                                                   execution_time, success)
                VALUES (999, '999', 'from a newer build', 'SQL', 'V999__newer.sql', 'test', 0, true)""").update();
        try {
            assertThatThrownBy(() -> new DatabaseStartupCheck(api).afterPropertiesSet())
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("schema is at version 999");
        } finally {
            owner.sql("DELETE FROM flyway_schema_history WHERE installed_rank = 999").update();
        }
        new DatabaseStartupCheck(api).afterPropertiesSet();
    }

    @Test
    void settingsDoNotPrintPasswords() {
        assertThat(new DatabaseMigrator.Settings("jdbc:postgresql://h/db", "owner", "owner-secret", "api",
                "api-secret-value").toString()).doesNotContain("secret");
    }

    // ---- Helpers -------------------------------------------------------------------------------

    private static void assertDenied(String sql) {
        assertThatThrownBy(() -> {
            try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement()) {
                st.execute(sql);
            }
        }).as(sql).isInstanceOfSatisfying(SQLException.class,
                e -> assertThat(e.getSQLState()).as(sql + ": " + e.getMessage()).isEqualTo(DENIED));
    }

    private static void assertState(String sqlState, Runnable statement) {
        assertThatThrownBy(statement::run).rootCause().isInstanceOfSatisfying(SQLException.class,
                e -> assertThat(e.getSQLState()).as(e.getMessage()).isEqualTo(sqlState));
    }

    /** Runs one statement as the API's limited role. */
    private static void asApi(String sql) {
        try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement()) {
            st.execute(sql);
        } catch (SQLException e) {
            throw new IllegalStateException(e.getMessage(), e);
        }
    }

    private static String roleOf(UUID user) {
        return owner.sql("SELECT role FROM admin_users WHERE id = :id").param("id", user).query(String.class).single();
    }

    private static UUID consoleUser(UUID tenant, String role) throws SQLException {
        try (Connection c = TestDatabase.ownerConnection()) {
            return Provisioning.createAdmin(c, tenant, unique() + "@u.example.test", Provisioning.temporaryPassword(),
                    role, Instant.now());
        }
    }

    private static String unique() {
        return "rules-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static UUID code(UUID tenant, UUID admin) {
        return owner.sql("""
                        INSERT INTO enrollment_codes (tenant_id, code_hash, created_by, created_at, expires_at)
                        VALUES (:t, sha256(gen_random_uuid()::text::bytea), :by, now(), now() + interval '15 min')
                        RETURNING id""")
                .param("t", tenant).param("by", admin).query(UUID.class).single();
    }

    private static UUID insertDevice(UUID tenant, UUID code) {
        return owner.sql("""
                        INSERT INTO devices (tenant_id, name, identity_public_key, identity_key_id,
                                             wireguard_public_key, enrollment_code_id, enrolled_at)
                        VALUES (:t, 'rules-device', sha256(gen_random_uuid()::text::bytea),
                                substr(encode(sha256(gen_random_uuid()::text::bytea), 'hex'), 1, 43),
                                sha256(gen_random_uuid()::text::bytea), :code, now())
                        RETURNING id""")
                .param("t", tenant).param("code", code).query(UUID.class).single();
    }

    private static UUID insertServer(UUID tenant, UUID code) {
        return owner.sql("""
                        INSERT INTO servers (tenant_id, name, identity_public_key, identity_key_id, enrollment_code_id,
                                             registered_at)
                        VALUES (:t, 'rules-server', sha256(gen_random_uuid()::text::bytea),
                                substr(encode(sha256(gen_random_uuid()::text::bytea), 'hex'), 1, 43), :code, now())
                        RETURNING id""")
                .param("t", tenant).param("code", code).query(UUID.class).single();
    }

    private static UUID device(UUID tenant, UUID admin) {
        return insertDevice(tenant, code(tenant, admin));
    }

    private static void setStatus(UUID device, String status, UUID admin) {
        owner.sql("""
                        UPDATE devices SET status = :s,
                               decided_at = coalesce(decided_at, now()), decided_by = coalesce(decided_by, :by),
                               revoked_at = CASE WHEN :s = 'REVOKED' THEN now() ELSE revoked_at END,
                               revoked_by = CASE WHEN :s = 'REVOKED' THEN CAST(:by AS uuid) ELSE revoked_by END,
                               -- An approved device has an address (D-SVPN-018): the next one never given.
                               tunnel_address = CASE WHEN :s = 'APPROVED' AND tunnel_address IS NULL
                                   THEN set_masklen((SELECT ipv4_block FROM tenants t WHERE t.id = devices.tenant_id)::inet
                                        + 256 + (SELECT count(*) FROM devices o WHERE o.tenant_id = devices.tenant_id
                                                 AND o.tunnel_address IS NOT NULL), 32)
                                   ELSE tunnel_address END
                        WHERE id = :id""")
                .param("s", status).param("by", admin).param("id", device).update();
    }

    private static UUID connection(UUID tenant, UUID admin, UUID one, UUID two) {
        return owner.sql("""
                        INSERT INTO connections (tenant_id, device_a_id, device_b_id, created_by, created_at)
                        VALUES (:t, LEAST(:one, :two), GREATEST(:one, :two), :by, now())
                        RETURNING id""")
                .param("t", tenant).param("one", one).param("two", two).param("by", admin).query(UUID.class)
                .single();
    }
}
