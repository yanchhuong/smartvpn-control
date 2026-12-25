package com.smartaxus.vpn.cloud;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import com.smartaxus.vpn.cloud.db.DatabaseMigrator;
import com.smartaxus.vpn.cloud.operator.Provisioning;
import com.smartaxus.vpn.cloud.signing.KeySet;
import com.smartaxus.vpn.cloud.signing.SigningKeys;
import com.smartaxus.vpn.cloud.support.TestDatabase;
import com.smartaxus.vpn.cloud.support.TestSigning;
import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import org.springframework.boot.SpringApplication;

/**
 * Runs the Cloud API on this computer for development, with its own PostgreSQL, so the web console
 * ({@code web-dashboard/}) has a real API to talk to. Test code: never in the jar.
 *
 * <pre>
 * ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.cloud.LocalDevServer
 * </pre>
 *
 * <ul>
 * <li>Listens on http://127.0.0.1:8085, the loopback address only. Change the port with
 * {@code -Dspring-boot.run.jvmArguments=-Dserver.port=N}.</li>
 * <li>Prepared as a deployment is: {@code migrate} runs as the schema owner, and the API connects as
 * the limited role it sets up ({@code smartvpn_api_dev}, with a new random password at every
 * start).</li>
 * <li>Data stays in {@code target/dev-postgres}, and the two-step sign-in key in
 * {@code target/dev-mfa.key}, until {@code ./mvnw clean}. Keep the two together.</li>
 * <li>With {@code SMARTVPN_DEV_ADMIN_EMAIL} set, makes a tenant "Development" with that administrator
 * if there is none yet, and prints the temporary password once.</li>
 * <li>Signs device configurations and Local Server snapshots with development keys in
 * {@code target/dev-signing}: two online keys and a key set signed by a development root, whose public
 * key is in {@code root.pub}.</li>
 * <li>Logs warnings and errors only (the test classes' logging setup), except Cloud's signing code, which
 * logs at INFO so the line naming the signing key and key set version shows.</li>
 * </ul>
 *
 * Not for production: the database trusts local connections, and cookies go over plain HTTP.
 */
public final class LocalDevServer {

    static final int POSTGRES_PORT = 54329;
    static final String DEFAULT_PORT = "8085";
    static final String API_ROLE = "smartvpn_api_dev";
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

        String adminEmail = System.getenv("SMARTVPN_DEV_ADMIN_EMAIL");
        if (adminEmail != null && !adminEmail.isBlank()) {
            createAdminIfMissing(url, adminEmail);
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
        if (System.getProperty("smartvpn.security.mfa-key-file") == null) {
            System.setProperty("smartvpn.security.mfa-key-file", Path.of("target", "dev-mfa.key").toAbsolutePath().toString());
        }
        if (System.getProperty("smartvpn.signing.key-file") == null) {
            devSigning(Path.of("target", "dev-signing").toAbsolutePath());
        }
        // The test classes' logback-test.xml shows warnings only. Keep the signing key's INFO line, which the
        // key rotation procedure tells operators to check (docs/design/offline-root-tool.md §5.3).
        if (System.getProperty("logging.level.com.smartaxus.vpn.cloud.signing") == null) {
            System.setProperty("logging.level.com.smartaxus.vpn.cloud.signing", "INFO");
        }
        SpringApplication.run(CloudApiApplication.class, args);
    }

    /**
     * Signing for development (D-SVPN-019): a development root, an online key and a key set signed by
     * that root, kept in {@code dir} and made again when missing or no longer valid. The development
     * root's private key is thrown away at once: only {@code root.pub} is kept, to build an engine that
     * trusts this server (linker variable {@code smartvpn/engine/internal/core/trust.devRootKey}). A release
     * engine never trusts it.
     */
    private static void devSigning(Path dir) throws IOException {
        Path rootPub = dir.resolve("root.pub");
        Path keyFile = dir.resolve("online.key");
        Path snapshotKeyFile = dir.resolve("snapshot.key");
        Path keySetFile = dir.resolve("keyset.jws");
        boolean usable = false;
        if (Files.exists(rootPub) && Files.exists(keyFile) && Files.exists(snapshotKeyFile)
                && Files.exists(keySetFile)) {
            try {
                byte[] root = SigningKeys.decode(Files.readString(rootPub).strip());
                KeySet keySet = KeySet.verify(Files.readString(keySetFile), root);
                // Keys made before Local Server snapshots (slice 2.2) have no snapshot key: make new ones.
                usable = keySet.keys().stream().allMatch(k -> k.validAt(Instant.now().plus(Duration.ofDays(1))))
                        && keySet.keys().stream().anyMatch(k -> KeySet.PURPOSE_SERVER_SNAPSHOT.equals(k.purpose()));
            } catch (RuntimeException e) {
                usable = false;
            }
        }
        if (!usable) {
            for (Path p : List.of(rootPub, keyFile, snapshotKeyFile, keySetFile)) {
                Files.deleteIfExists(p);
            }
            Files.createDirectories(dir);
            TestSigning.create(dir);
            System.out.println("Development signing keys made in " + dir + ". Build the engine with root.pub from there.");
        }
        System.setProperty("smartvpn.signing.root-public-key", Files.readString(rootPub).strip());
        System.setProperty("smartvpn.signing.key-file", keyFile.toString());
        System.setProperty("smartvpn.signing.key-set-file", keySetFile.toString());
        System.setProperty("smartvpn.signing.snapshot-key-file", snapshotKeyFile.toString());
        System.out.println("Development root key (for the engine build): " + Files.readString(rootPub).strip());
    }

    private static void createAdminIfMissing(String url, String email) throws SQLException {
        try (Connection c = DriverManager.getConnection(url, OWNER, "")) {
            try (PreparedStatement ps = c.prepareStatement("SELECT 1 FROM admin_users WHERE email = ?")) {
                ps.setString(1, Provisioning.normalizeEmail(email));
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        System.out.println("Development administrator " + email + " already exists.");
                        return;
                    }
                }
            }
            String password = Provisioning.temporaryPassword();
            Provisioning.createTenant(c, "Development", email, password, Instant.now());
            System.out.println("Development tenant created. Owner: " + Provisioning.normalizeEmail(email));
            System.out.println("Temporary password (shown once, must be changed at first sign-in): " + password);
        }
    }
}
