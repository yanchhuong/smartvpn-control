package com.smartaxus.vpn.local.db;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.flywaydb.core.Flyway;
import org.postgresql.PGConnection;

/**
 * The only code that changes the schema. It runs as a separate step (the {@code migrate} command or a
 * test's setup) with the schema owner's credentials, which the running API never has.
 *
 * <ol>
 * <li>Applies the migrations in {@code db/migration}. They create the group role
 * {@value #API_GROUP_ROLE} and grant it exactly the rights the API needs.</li>
 * <li>Creates or checks the API's login role, makes it a member of that group, and sets its password.
 * A role that is a superuser, may create roles or databases, may replicate, bypasses row-level
 * security or owns anything in this database is refused, and nothing about it is changed.</li>
 * </ol>
 */
public final class DatabaseMigrator {

    /**
     * The group role the migrations grant rights to. It cannot log in. Not Cloud's name
     * ({@code smartvpn_api}): PostgreSQL roles belong to the whole server, not to one database, so if
     * Cloud's and the Local Server's databases ever share a PostgreSQL server (a development machine),
     * one group would hold the rights of both.
     */
    public static final String API_GROUP_ROLE = "smartvpn_local_api";

    static final String MIGRATIONS = "classpath:db/migration";
    static final String HISTORY_TABLE = "flyway_schema_history";

    private static final Pattern ROLE_NAME = Pattern.compile("[a-z_][a-z0-9_]{0,62}");
    private static final int MIN_PASSWORD_LENGTH = 16;

    private DatabaseMigrator() {
    }

    /**
     * @param url JDBC URL of the database, without credentials
     * @param ownerUser the role that owns the schema
     * @param ownerPassword its password; may be empty where the database trusts local connections
     * @param apiUser the login role the running API will use
     * @param apiPassword its password
     */
    public record Settings(String url, String ownerUser, String ownerPassword, String apiUser, String apiPassword) {

        @Override
        public String toString() {
            return "Settings[url=" + url + ", ownerUser=" + ownerUser + ", apiUser=" + apiUser + "]";
        }
    }

    /** What {@link #migrate} did. */
    public record Result(int migrationsApplied, String schemaVersion, boolean apiRoleCreated) {
    }

    public static Result migrate(Settings s) {
        requireRoleName("database owner", s.ownerUser());
        requireRoleName("API role", s.apiUser());
        if (s.apiUser().equals(s.ownerUser())) {
            throw new IllegalArgumentException("The API role must not be the schema owner (" + s.ownerUser() + ").");
        }
        if (s.apiUser().equals(API_GROUP_ROLE)) {
            throw new IllegalArgumentException("The API's login role needs a name other than " + API_GROUP_ROLE
                    + ", which is the group the rights are granted to.");
        }
        if (s.apiPassword() == null || s.apiPassword().length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("The API role's password must have at least " + MIN_PASSWORD_LENGTH
                    + " characters.");
        }

        Flyway flyway = Flyway.configure()
                .dataSource(s.url(), s.ownerUser(), s.ownerPassword())
                .locations(MIGRATIONS)
                .table(HISTORY_TABLE)
                .validateMigrationNaming(true)
                .cleanDisabled(true)
                .load();
        var migrated = flyway.migrate();
        // Read back what the database is at now: the migrate result names a version only when it applied one.
        var current = flyway.info().current();
        String schemaVersion = current == null || current.getVersion() == null
                ? "none" : current.getVersion().getVersion();

        boolean created;
        try (Connection c = DriverManager.getConnection(s.url(), s.ownerUser(), s.ownerPassword())) {
            c.setAutoCommit(false);
            created = ensureApiRole(c, s.apiUser(), s.apiPassword());
            c.commit();
        } catch (SQLException e) {
            throw new IllegalStateException("Could not set up the API's database role: " + e.getMessage(), e);
        }
        return new Result(migrated.migrationsExecuted, schemaVersion, created);
    }

    private static boolean ensureApiRole(Connection c, String role, String password) throws SQLException {
        String name = quote(role);
        List<String> refusals = refusals(c, role);
        boolean created = refusals == null;
        if (created) {
            execute(c, "CREATE ROLE " + name
                    + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT");
        } else if (!refusals.isEmpty()) {
            throw new IllegalStateException("The database role " + role + " " + String.join(", ", refusals)
                    + ". The API must connect as a role that can only read and write rows. Nothing was changed.");
        } else {
            execute(c, "ALTER ROLE " + name + " LOGIN INHERIT");
        }
        // The driver hashes the password here and sends only the SCRAM verifier, so the password
        // itself reaches neither the server's log nor its statement history.
        c.unwrap(PGConnection.class).alterUserPassword(role, password.toCharArray(), "scram-sha-256");

        execute(c, "GRANT " + API_GROUP_ROLE + " TO " + name);
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("SELECT current_database()")) {
            rs.next();
            execute(c, "GRANT CONNECT ON DATABASE " + quote(rs.getString(1)) + " TO " + name);
        }
        // So the API can check at startup that the schema is the version it was built for.
        execute(c, "GRANT SELECT ON " + HISTORY_TABLE + " TO " + API_GROUP_ROLE);
        return created;
    }

    /** Why {@code role} must not be the API's role; empty if it may; null if it does not exist. */
    private static List<String> refusals(Connection c, String role) throws SQLException {
        String sql = """
                SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
                       EXISTS (SELECT 1 FROM pg_class k JOIN pg_namespace n ON n.oid = k.relnamespace
                               WHERE k.relowner = r.oid AND n.nspname NOT IN ('pg_catalog', 'information_schema'))
                           AS owner
                FROM pg_roles r WHERE r.rolname = ?""";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, role);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                List<String> reasons = new ArrayList<>();
                if (rs.getBoolean("rolsuper")) {
                    reasons.add("is a superuser");
                }
                if (rs.getBoolean("rolcreaterole")) {
                    reasons.add("may create roles");
                }
                if (rs.getBoolean("rolcreatedb")) {
                    reasons.add("may create databases");
                }
                if (rs.getBoolean("rolreplication")) {
                    reasons.add("may replicate");
                }
                if (rs.getBoolean("rolbypassrls")) {
                    reasons.add("bypasses row-level security");
                }
                if (rs.getBoolean("owner")) {
                    reasons.add("owns tables or other objects in this database");
                }
                return reasons;
            }
        }
    }

    private static void requireRoleName(String what, String name) {
        if (name == null || !ROLE_NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("The " + what + " name must be lower-case letters, digits and "
                    + "underscores, starting with a letter or underscore.");
        }
    }

    private static String quote(String identifier) {
        return '"' + identifier.replace("\"", "\"\"") + '"';
    }

    private static void execute(Connection c, String sql) throws SQLException {
        try (Statement st = c.createStatement()) {
            st.execute(sql);
        }
    }
}
