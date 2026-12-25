package com.smartaxus.vpn.local;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;

import com.smartaxus.vpn.local.db.DatabaseMigrator;
import com.smartaxus.vpn.local.operator.Provisioning;
import com.smartaxus.vpn.local.support.TestDatabase;
import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import org.springframework.boot.SpringApplication;

/**
 * Runs the Local Server API on this computer for development, with its own PostgreSQL, so the local
 * dashboard has a real API to talk to. Test code: never in the jar.
 *
 * <pre>
 * ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.local.LocalDevServer
 * </pre>
 *
 * <ul>
 * <li>Listens on http://127.0.0.1:8090, the loopback address only. Change the port with
 * {@code -Dspring-boot.run.jvmArguments=-Dserver.port=N}.</li>
 * <li>Its PostgreSQL listens on port 54339, not Cloud's development port 54329, so both can run at
 * once.</li>
 * <li>Prepared as a deployment is: {@code migrate} runs as the schema owner, and the API connects as
 * the limited role it sets up ({@code smartvpn_local_api_dev}, with a new random password at every
 * start).</li>
 * <li>Data stays in {@code target/dev-postgres}, and the two-step sign-in key in
 * {@code target/dev-mfa.key}, until {@code ./mvnw clean}. Keep the two together.</li>
 * <li>With {@code SMARTVPN_DEV_OWNER_EMAIL} set, makes that user the first owner if there are no local
 * users yet, and prints the temporary password once.</li>
 * <li>Registers with the Cloud API at {@code SMARTVPN_CLOUD_URL}, by default Cloud's development
 * server at http://127.0.0.1:8085. The server's identity key is kept in {@code target/dev-identity}:
 * delete it together with {@code target/dev-postgres}, or not at all, because the database records the
 * registration made with that key.</li>
 * </ul>
 *
 * Not for production: the database trusts local connections, and cookies go over plain HTTP.
 */
public final class LocalDevServer {

    static final int POSTGRES_PORT = 54339;
    static final String DEFAULT_PORT = "8090";
    static final String DEFAULT_CLOUD_URL = "http://127.0.0.1:8085";
    static final String API_ROLE = "smartvpn_local_api_dev";
    static final String OWNER = "postgres";

    private LocalDevServer() {
    }

    public static void main(String[] args) throws IOException, SQLException {
        EmbeddedPostgres postgres = EmbeddedPostgres.builder()
                .setDataDirectory(Path.of("target", "dev-postgres").toAbsolutePath())
                .setCleanDataDirectory(false)
                .setPort(POSTGRES_PORT)
                .start();
        String url = postgres.getJdbcUrl(OWNER, "postgres").replaceFirst("\\?user=[^&]*$", "");
        String apiPassword = TestDatabase.randomHex(24);
        DatabaseMigrator.migrate(new DatabaseMigrator.Settings(url, OWNER, "", API_ROLE, apiPassword));

        String ownerEmail = System.getenv("SMARTVPN_DEV_OWNER_EMAIL");
        if (ownerEmail != null && !ownerEmail.isBlank()) {
            createOwnerIfNoUsers(url, ownerEmail);
        }

        System.setProperty("spring.datasource.url", url);
        System.setProperty("spring.datasource.username", API_ROLE);
        System.setProperty("spring.datasource.password", apiPassword);
        System.setProperty("server.address", "127.0.0.1");
        if (System.getProperty("server.port") == null) {
            System.setProperty("server.port", DEFAULT_PORT);
        }
        // No TLS here, so the session and CSRF cookies go without Secure.
        System.setProperty("server.servlet.session.cookie.secure", "false");
        if (System.getProperty("smartvpn.local.security.mfa-key-file") == null) {
            System.setProperty("smartvpn.local.security.mfa-key-file",
                    Path.of("target", "dev-mfa.key").toAbsolutePath().toString());
        }
        if (System.getProperty("smartvpn.local.cloud.key-dir") == null) {
            System.setProperty("smartvpn.local.cloud.key-dir",
                    Path.of("target", "dev-identity").toAbsolutePath().toString());
        }
        if (System.getProperty("smartvpn.local.cloud.url") == null) {
            String cloud = System.getenv("SMARTVPN_CLOUD_URL");
            System.setProperty("smartvpn.local.cloud.url",
                    cloud == null || cloud.isBlank() ? DEFAULT_CLOUD_URL : cloud);
        }
        SpringApplication.run(LocalServerApplication.class, args);
    }

    private static void createOwnerIfNoUsers(String url, String email) throws SQLException {
        try (Connection c = DriverManager.getConnection(url, OWNER, "")) {
            try (Statement st = c.createStatement();
                    ResultSet rs = st.executeQuery("SELECT EXISTS (SELECT 1 FROM admin_users)")) {
                rs.next();
                if (rs.getBoolean(1)) {
                    System.out.println("Local users already exist; no development owner was made.");
                    return;
                }
            }
            String password = Provisioning.temporaryPassword();
            Provisioning.createFirstOwner(c, email, password, Instant.now());
            System.out.println("Development owner created: " + Provisioning.normalizeEmail(email));
            System.out.println("Temporary password (shown once, must be changed at first sign-in): " + password);
        }
    }
}
