package com.smartaxus.vpn.cloud.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HexFormat;

import com.smartaxus.vpn.cloud.db.DatabaseMigrator;
import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * One real PostgreSQL for the whole test run, started by the tests themselves (no Docker), and
 * prepared the way a deployment is: the migrate step runs as the owner and makes the limited role
 * that the application under test then connects as.
 *
 * <p>Embedded PostgreSQL trusts local connections, so these tests prove what each role may do, not
 * that its password is checked.
 */
public final class TestDatabase {

    public static final String OWNER = "postgres";
    public static final String API_ROLE = "smartvpn_api_test";

    private static final String API_PASSWORD = randomHex(24);
    private static EmbeddedPostgres postgres;
    private static String url;
    private static String mfaKeyFile;

    private TestDatabase() {
    }

    /** JDBC URL without credentials. Starts and migrates the database on first use. */
    public static synchronized String jdbcUrl() {
        if (url == null) {
            try {
                postgres = EmbeddedPostgres.builder().start();
            } catch (IOException e) {
                throw new UncheckedIOException("Could not start embedded PostgreSQL", e);
            }
            String plain = postgres.getJdbcUrl(OWNER, "postgres").replaceFirst("\\?user=[^&]*$", "");
            DatabaseMigrator.migrate(new DatabaseMigrator.Settings(plain, OWNER, "", API_ROLE, API_PASSWORD));
            url = plain;
        }
        return url;
    }

    public static String apiPassword() {
        return API_PASSWORD;
    }

    public static Connection ownerConnection() throws SQLException {
        return DriverManager.getConnection(jdbcUrl(), OWNER, "");
    }

    /** A connection as the limited role the API uses. */
    public static Connection apiConnection() throws SQLException {
        return DriverManager.getConnection(jdbcUrl(), API_ROLE, API_PASSWORD);
    }

    /** Queries as the schema owner: for test setup and for looking at what the API stored. */
    public static JdbcClient owner() {
        return JdbcClient.create(new DriverManagerDataSource(jdbcUrl(), OWNER, ""));
    }

    public static synchronized String mfaKeyFile() {
        if (mfaKeyFile == null) {
            try {
                mfaKeyFile = Files.createTempDirectory("smartvpn-test-keys").resolve("mfa.key").toString();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return mfaKeyFile;
    }

    public static String randomHex(int bytes) {
        byte[] raw = new byte[bytes];
        new SecureRandom().nextBytes(raw);
        return HexFormat.of().formatHex(raw);
    }
}
