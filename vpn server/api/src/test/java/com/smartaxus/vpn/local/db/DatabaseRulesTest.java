package com.smartaxus.vpn.local.db;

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

import com.smartaxus.vpn.local.operator.Provisioning;
import com.smartaxus.vpn.local.support.TestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * What the database enforces by itself, whatever the application does. These tests talk to
 * PostgreSQL directly, as the API's limited role and as the schema owner. Each starts on a newly
 * installed Local Server with one owner.
 */
class DatabaseRulesTest {

    /** PostgreSQL's "permission denied" (also raised by the append-only trigger). */
    private static final String DENIED = "42501";
    private static final String FOREIGN_KEY = "23503";
    private static final String CHECK = "23514";
    private static final String GROUP = DatabaseMigrator.API_GROUP_ROLE;

    private final JdbcClient owner = TestDatabase.owner();
    private UUID firstOwner;

    @BeforeEach
    void freshServer() throws SQLException {
        TestDatabase.reset();
        try (Connection c = TestDatabase.ownerConnection()) {
            firstOwner = Provisioning.createFirstOwner(c, unique() + "@example.test", Provisioning.temporaryPassword(),
                    Instant.now());
        }
    }

    // ---- The API's role ------------------------------------------------------------------------

    @Test
    void apiRoleIsNotPrivilegedAndOwnsNothing() throws SQLException {
        try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement();
                ResultSet rs = st.executeQuery("""
                        SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
                               (SELECT count(*) FROM pg_class k WHERE k.relowner = r.oid) AS owned,
                               pg_has_role(r.oid, 'smartvpn_local_api', 'MEMBER') AS member
                        FROM pg_roles r WHERE r.rolname = current_user""")) {
            assertThat(rs.next()).isTrue();
            assertThat(rs.getBoolean("rolsuper")).isFalse();
            assertThat(rs.getBoolean("rolcreaterole")).isFalse();
            assertThat(rs.getBoolean("rolcreatedb")).isFalse();
            assertThat(rs.getBoolean("rolreplication")).isFalse();
            assertThat(rs.getBoolean("rolbypassrls")).isFalse();
            assertThat(rs.getInt("owned")).isZero();
            assertThat(rs.getBoolean("member")).isTrue();
        }
    }

    @Test
    void apiRoleCannotChangeTheSchema() {
        assertDenied("CREATE TABLE sneaky (id int)");
        assertDenied("DROP TABLE admin_users");
        assertDenied("ALTER TABLE admin_users ADD COLUMN note text");
        assertDenied("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change");
        assertDenied("DROP TRIGGER admin_users_keep_an_owner ON admin_users");
        assertDenied("CREATE ROLE sneaky_role");
        assertDenied("DELETE FROM flyway_schema_history");
    }

    @Test
    void apiRoleCannotDeleteLocalUsersOrChangeTheirEmail() {
        assertDenied("UPDATE admin_users SET email = 'x@example.test'");
        assertDenied("UPDATE admin_users SET created_by = NULL");
        assertDenied("UPDATE admin_users SET created_at = now()");
        assertDenied("UPDATE admin_users SET id = gen_random_uuid()");
        assertDenied("DELETE FROM admin_users");
        assertDenied("TRUNCATE admin_users");
    }

    /**
     * The API may add a local user, but only one who must replace a temporary password and set up
     * two-step sign-in. The columns that could skip this are not the API's to fill in.
     */
    @Test
    void apiRoleCanOnlyAddLocalUsersWhoMustFinishSetup() throws SQLException {
        String columns = "email, password_hash, role, created_at";
        String values = "'%s', '{bcrypt}x', 'ADMIN', now()";
        assertDenied("INSERT INTO admin_users (" + columns + ", must_change_password) VALUES ("
                + values.formatted(unique() + "@example.test") + ", false)");
        assertDenied("INSERT INTO admin_users (" + columns + ", mfa_secret, mfa_confirmed_at) VALUES ("
                + values.formatted(unique() + "@example.test") + ", '\\x00', now())");
        assertDenied("INSERT INTO admin_users (" + columns + ", enabled) VALUES ("
                + values.formatted(unique() + "@example.test") + ", true)");
        assertDenied("INSERT INTO admin_users (" + columns + ", session_epoch) VALUES ("
                + values.formatted(unique() + "@example.test") + ", 5)");
        assertDenied("INSERT INTO admin_users (id, " + columns + ") VALUES ('" + UUID.randomUUID() + "', "
                + values.formatted(unique() + "@example.test") + ")");

        // With the allowed columns: a user who starts with the setup to do.
        String email = unique() + "@example.test";
        try (Connection c = TestDatabase.apiConnection(); Statement st = c.createStatement()) {
            st.execute("INSERT INTO admin_users (" + columns + ", created_by) VALUES (" + values.formatted(email)
                    + ", '" + firstOwner + "')");
        }
        assertThat(owner.sql("""
                        SELECT must_change_password AND enabled AND mfa_secret IS NULL AND mfa_confirmed_at IS NULL
                               AND session_epoch = 0
                        FROM admin_users WHERE email = :e""")
                .param("e", email).query(Boolean.class).single()).isTrue();
        // Created by a user who does not exist.
        assertState(FOREIGN_KEY, () -> asApi("INSERT INTO admin_users (" + columns + ", created_by) VALUES ("
                + values.formatted(unique() + "@example.test") + ", '" + UUID.randomUUID() + "')"));
        // A role that does not exist, and an email that is not lower case.
        assertState(CHECK, () -> asApi("INSERT INTO admin_users (" + columns + ") VALUES ("
                + values.formatted(unique() + "@example.test").replace("'ADMIN'", "'ROOT'") + ")"));
        assertState(CHECK, () -> asApi("INSERT INTO admin_users (" + columns + ") VALUES ("
                + values.formatted("Upper-" + unique() + "@example.test") + ")"));
    }

    // ---- The server always keeps an enabled owner ----------------------------------------------

    @Test
    void theOnlyOwnerCannotBeDemotedOrDisabledEvenByTheSchemaOwner() throws SQLException {
        UUID first = firstOwner;
        assertThat(roleOf(first)).isEqualTo("OWNER");
        assertState(CHECK, () -> asApi("UPDATE admin_users SET role = 'ADMIN' WHERE id = '" + first + "'"));
        assertState(CHECK, () -> asApi("UPDATE admin_users SET enabled = false WHERE id = '" + first + "'"));
        assertState(CHECK, () -> owner.sql("UPDATE admin_users SET role = 'VIEWER' WHERE id = :id")
                .param("id", first).update());
        // Another owner: now either one may go, but not both.
        UUID second = localUser("OWNER");
        asApi("UPDATE admin_users SET role = 'ADMIN' WHERE id = '" + first + "'");
        assertState(CHECK, () -> asApi("UPDATE admin_users SET enabled = false WHERE id = '" + second + "'"));
        // Changes that keep an owner are not touched: promoting, and changing a non-owner.
        asApi("UPDATE admin_users SET role = 'AUDITOR' WHERE id = '" + first + "'");
        asApi("UPDATE admin_users SET enabled = false WHERE id = '" + first + "'");
        asApi("UPDATE admin_users SET enabled = true, role = 'OWNER' WHERE id = '" + first + "'");
        asApi("UPDATE admin_users SET enabled = false WHERE id = '" + second + "'");
        assertThat(owner.sql("SELECT count(*) FROM admin_users WHERE role = 'OWNER' AND enabled")
                .query(Long.class).single()).isEqualTo(1);
    }

    /** Two owners demoting each other at the same moment: one change waits for the other, then fails. */
    @Test
    void twoOwnersCannotRemoveEachOtherAtTheSameTime() throws Exception {
        UUID one = firstOwner;
        UUID two = localUser("OWNER");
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

    // ---- Rights --------------------------------------------------------------------------------

    /** Every table and exactly what the API may do with it. A new table must be added here. */
    @Test
    void everyTableHasExactlyTheListedRights() {
        // admin_users: INSERT and UPDATE of listed columns only, checked below.
        Map<String, String> expected = new TreeMap<>(Map.of(
                "admin_users", "SELECT",
                "audit_events", "INSERT,SELECT",
                "flyway_schema_history", "SELECT",
                "rate_limits", "DELETE,INSERT,SELECT,UPDATE",
                "registrations", "INSERT,SELECT"));
        Map<String, String> actual = new TreeMap<>();
        owner.sql("""
                        SELECT c.relname AS name,
                               coalesce((SELECT string_agg(p, ',' ORDER BY p)
                                         FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',
                                                           'REFERENCES','TRIGGER']) AS p
                                         WHERE has_table_privilege(CAST(:group AS name), c.oid, p)), '') AS rights
                        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                        """)
                .param("group", GROUP)
                .query((rs, n) -> actual.put(rs.getString("name"), rs.getString("rights"))).list();
        assertThat(actual).isEqualTo(expected);

        // Column rights: the only columns the API may update.
        Map<String, String> columns = new TreeMap<>();
        owner.sql("""
                        SELECT table_name, string_agg(column_name, ',' ORDER BY column_name) AS cols
                        FROM information_schema.column_privileges
                        WHERE grantee = :group AND privilege_type = 'UPDATE' AND table_schema = 'public'
                          AND table_name <> 'rate_limits'
                        GROUP BY table_name
                        """)
                .param("group", GROUP)
                .query((rs, n) -> columns.put(rs.getString("table_name"), rs.getString("cols"))).list();
        assertThat(columns).isEqualTo(new TreeMap<>(Map.of(
                "admin_users", "enabled,mfa_confirmed_at,mfa_last_step,mfa_secret,must_change_password,"
                        + "password_hash,role,session_epoch",
                "registrations", "last_attempt_at,last_contact_at,last_error,reset_at,reset_by,status,"
                        + "status_changed_at")));

        // Sequences: none the API may use.
        Map<String, String> sequences = new TreeMap<>();
        owner.sql("""
                        SELECT c.relname AS name,
                               coalesce((SELECT string_agg(p, ',' ORDER BY p)
                                         FROM unnest(ARRAY['SELECT','UPDATE','USAGE']) AS p
                                         WHERE has_sequence_privilege(CAST(:group AS name), c.oid, p)), '') AS rights
                        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'public' AND c.relkind = 'S'
                        """)
                .param("group", GROUP)
                .query((rs, n) -> sequences.put(rs.getString("name"), rs.getString("rights"))).list();
        assertThat(sequences).isEqualTo(new TreeMap<>(Map.of("audit_events_seq_seq", "")));

        // The only columns the API may fill in when it adds a local user.
        assertThat(owner.sql("""
                        SELECT string_agg(column_name, ',' ORDER BY column_name)
                        FROM information_schema.column_privileges
                        WHERE grantee = :group AND privilege_type = 'INSERT' AND table_schema = 'public'
                          AND table_name = 'admin_users'
                        """).param("group", GROUP).query(String.class).single())
                .isEqualTo("created_at,created_by,email,password_hash,role");
    }

    @Test
    void noTableHasAColumnForAPrivateKeyOrATenant() {
        // One exception: registrations.tenant_id records which Cloud tenant this server was registered
        // into, as Cloud answered (D-SVPN-024). It is shown, never used to scope anything: a Local Server
        // serves one company.
        assertThat(owner.sql("""
                        SELECT table_name || '.' || column_name FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND (column_name ILIKE '%private%' OR column_name ILIKE '%secret_key%'
                               OR column_name ILIKE '%tenant%')
                        """).query(String.class).list()).containsExactly("registrations.tenant_id");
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

    // ---- The migrate step ----------------------------------------------------------------------

    @Test
    void migrateRefusesAPrivilegedOrSharedApiRole() {
        String url = TestDatabase.jdbcUrl();
        String password = TestDatabase.randomHex(16);
        // The owner itself.
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                TestDatabase.OWNER, password))).hasMessageContaining("must not be the schema owner");
        // The group itself.
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                GROUP, password))).hasMessageContaining("needs a name other than " + GROUP);
        // A role that may create roles.
        owner.sql("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rules_privileged') THEN "
                + "CREATE ROLE rules_privileged LOGIN CREATEROLE; END IF; END $$").update();
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                "rules_privileged", password))).hasMessageContaining("may create roles")
                .hasMessageContaining("Nothing was changed");
        assertThat(owner.sql("SELECT pg_has_role('rules_privileged', CAST(:group AS name), 'MEMBER')")
                .param("group", GROUP).query(Boolean.class).single()).isFalse();
        // A short password, and a name that is not a plain identifier.
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                "some_role", "short"))).hasMessageContaining("at least 16");
        assertThatThrownBy(() -> DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, TestDatabase.OWNER, "",
                "x\"; DROP TABLE admin_users; --", password))).hasMessageContaining("name must be");
    }

    @Test
    void migrateTwiceChangesNothing() {
        DatabaseMigrator.Result again = DatabaseMigrator.migrate(new DatabaseMigrator.Settings(TestDatabase.jdbcUrl(),
                TestDatabase.OWNER, "", TestDatabase.API_ROLE, TestDatabase.apiPassword()));
        assertThat(again.migrationsApplied()).isZero();
        assertThat(again.apiRoleCreated()).isFalse();
        assertThat(again.schemaVersion()).isEqualTo(Integer.toString(DatabaseStartupCheck.expectedVersion()));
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

    private String roleOf(UUID user) {
        return owner.sql("SELECT role FROM admin_users WHERE id = :id").param("id", user).query(String.class).single();
    }

    private static UUID localUser(String role) throws SQLException {
        try (Connection c = TestDatabase.ownerConnection()) {
            return Provisioning.createUser(c, unique() + "@example.test", Provisioning.temporaryPassword(), role,
                    Instant.now());
        }
    }

    private static String unique() {
        return "rules-" + UUID.randomUUID().toString().substring(0, 8);
    }
}
