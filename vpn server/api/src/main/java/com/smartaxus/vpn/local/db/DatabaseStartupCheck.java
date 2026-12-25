package com.smartaxus.vpn.local.db;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Refuses to start the API when its database connection is not what it must be:
 * <ul>
 * <li>the role is privileged or owns part of the schema (it must be the limited role made by the
 * migrate step, so a fault in the API cannot change the schema or the audit log);</li>
 * <li>the schema is not the version this build was made for (migrations run as a separate step,
 * so the API checks instead of migrating).</li>
 * </ul>
 */
@Component
public class DatabaseStartupCheck implements InitializingBean {

    private static final Pattern VERSIONED = Pattern.compile("V(\\d+)__.+\\.sql");

    private final JdbcClient jdbc;

    public DatabaseStartupCheck(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void afterPropertiesSet() {
        checkRole();
        checkSchemaVersion();
    }

    private void checkRole() {
        List<String> problems = jdbc.sql("""
                        SELECT r.rolname, r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
                               EXISTS (SELECT 1 FROM pg_class k JOIN pg_namespace n ON n.oid = k.relnamespace
                                       WHERE k.relowner = r.oid
                                         AND n.nspname NOT IN ('pg_catalog', 'information_schema')) AS owner,
                               pg_has_role(r.oid, CAST(:group AS name), 'MEMBER') AS member
                        FROM pg_roles r WHERE r.rolname = current_user
                        """)
                .param("group", DatabaseMigrator.API_GROUP_ROLE)
                .query((rs, n) -> {
                    List<String> found = new ArrayList<>();
                    if (rs.getBoolean("rolsuper")) {
                        found.add("is a superuser");
                    }
                    if (rs.getBoolean("rolcreaterole")) {
                        found.add("may create roles");
                    }
                    if (rs.getBoolean("rolcreatedb")) {
                        found.add("may create databases");
                    }
                    if (rs.getBoolean("rolreplication")) {
                        found.add("may replicate");
                    }
                    if (rs.getBoolean("rolbypassrls")) {
                        found.add("bypasses row-level security");
                    }
                    if (rs.getBoolean("owner")) {
                        found.add("owns tables or other objects");
                    }
                    if (!rs.getBoolean("member")) {
                        found.add("is not a member of " + DatabaseMigrator.API_GROUP_ROLE);
                    }
                    return found;
                })
                .single();
        if (!problems.isEmpty()) {
            throw new IllegalStateException("The API's database role " + String.join(", ", problems)
                    + ". Run the migrate command and connect as the limited role it sets up.");
        }
    }

    private void checkSchemaVersion() {
        int expected = expectedVersion();
        Integer actual = jdbc.sql("SELECT max(version::integer) FROM " + DatabaseMigrator.HISTORY_TABLE
                        + " WHERE success AND version IS NOT NULL")
                .query(Integer.class).optional().orElse(null);
        if (actual == null || actual != expected) {
            throw new IllegalStateException("The database schema is at version " + actual + ", and this build needs "
                    + "version " + expected + ". Run the migrate command of this build first.");
        }
    }

    /** The highest migration version packaged with this build. */
    static int expectedVersion() {
        try {
            Resource[] files = new PathMatchingResourcePatternResolver()
                    .getResources(DatabaseMigrator.MIGRATIONS + "/V*__*.sql");
            int highest = 0;
            for (Resource file : files) {
                Matcher m = VERSIONED.matcher(String.valueOf(file.getFilename()));
                if (m.matches()) {
                    highest = Math.max(highest, Integer.parseInt(m.group(1)));
                }
            }
            if (highest == 0) {
                throw new IllegalStateException("No migrations are packaged with this build.");
            }
            return highest;
        } catch (IOException e) {
            throw new IllegalStateException("Could not read the packaged migrations", e);
        }
    }
}
