package com.smartaxus.vpn.cloud.operator;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.security.KeyPair;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import com.smartaxus.vpn.cloud.db.DatabaseMigrator;
import com.smartaxus.vpn.cloud.signing.SigningKeyFile;
import com.smartaxus.vpn.cloud.signing.SigningKeys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Commands an operator runs with the database owner's credentials, outside the running API:
 *
 * <pre>
 * migrate                                         apply migrations, set up the API's limited role
 * create-tenant --name NAME --admin-email EMAIL   create a tenant and its first owner
 * reset-user --email EMAIL                        new temporary password, two-step sign-in set up again
 * create-signing-key --out FILE                   make Cloud's online signing key (D-SVPN-019); no database
 * </pre>
 *
 * Settings come from the environment, never from the command line, so passwords do not appear in the
 * process list or the shell history: SMARTVPN_DB_URL, SMARTVPN_DB_OWNER_USER,
 * SMARTVPN_DB_OWNER_PASSWORD and, for migrate, SMARTVPN_DB_API_USER and SMARTVPN_DB_API_PASSWORD.
 */
public final class Operator {

    private static final Set<String> COMMANDS = Set.of("migrate", "create-tenant", "reset-user",
            "create-signing-key", "help");
    private static final String UNDEFINED_TABLE = "42P01";

    private Operator() {
    }

    public static boolean isCommand(String arg) {
        return COMMANDS.contains(arg);
    }

    /**
     * Limits what libraries print during a command to warnings and errors. A command runs before the
     * application sets up logging, and the logging library's own default prints everything, down to
     * debug detail: that buries the lines an operator must read (the temporary password is shown
     * once) and prints whatever a library chooses to. A command prints its own result instead.
     */
    public static void quietLogging() {
        if (LoggerFactory.getILoggerFactory() instanceof LoggerContext context) {
            context.getLogger(Logger.ROOT_LOGGER_NAME).setLevel(Level.WARN);
        }
    }

    /** Runs one command and returns the process exit code: 0 done, 1 failed, 2 wrong usage. */
    public static int run(String[] args, Map<String, String> env, PrintStream out, PrintStream err) {
        try {
            return switch (args[0]) {
                case "migrate" -> migrate(args, env, out);
                case "create-tenant" -> createTenant(args, env, out);
                case "reset-user" -> resetUser(args, env, out);
                case "create-signing-key" -> createSigningKey(args, out);
                default -> {
                    usage(out);
                    yield 0;
                }
            };
        } catch (UsageException e) {
            err.println("error: " + e.getMessage());
            usage(err);
            return 2;
        } catch (SQLException | IOException | RuntimeException e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
    }

    /**
     * Makes a new online signing key on this server. The private key goes into FILE, readable by its
     * owner only, and never leaves this machine. Only the public key is printed: carry it to the
     * offline computer, where the root key signs it into a new key set.
     */
    private static int createSigningKey(String[] args, PrintStream out) throws IOException {
        Map<String, String> options = options(args, Set.of("--out"));
        String file = options.get("--out");
        if (file == null || file.isBlank()) {
            throw new UsageException("create-signing-key needs --out FILE");
        }
        KeyPair pair = SigningKeys.generate();
        Path path = Path.of(file);
        SigningKeyFile.create(path, pair.getPrivate());
        byte[] raw = SigningKeys.raw(pair.getPublic());
        out.println("Signing key written to " + path.toAbsolutePath() + " (readable by its owner only).");
        out.println("Public key: " + SigningKeys.encode(raw));
        out.println("Key ID:     " + SigningKeys.keyId(raw));
        out.println("Next: have the offline root key sign a key set that lists this public key for device-config,");
        out.println("then set SMARTVPN_SIGNING_KEY_FILE and SMARTVPN_SIGNING_KEY_SET_FILE and restart the API.");
        return 0;
    }

    private static int migrate(String[] args, Map<String, String> env, PrintStream out) {
        if (args.length != 1) {
            throw new UsageException("migrate takes no arguments");
        }
        DatabaseMigrator.Result result = DatabaseMigrator.migrate(new DatabaseMigrator.Settings(
                required(env, "SMARTVPN_DB_URL"), required(env, "SMARTVPN_DB_OWNER_USER"),
                env.getOrDefault("SMARTVPN_DB_OWNER_PASSWORD", ""), required(env, "SMARTVPN_DB_API_USER"),
                required(env, "SMARTVPN_DB_API_PASSWORD")));
        out.println("Migrations applied: " + result.migrationsApplied() + ". Schema version: "
                + result.schemaVersion() + ".");
        out.println("API role " + env.get("SMARTVPN_DB_API_USER") + ": "
                + (result.apiRoleCreated() ? "created" : "checked") + ", password set.");
        return 0;
    }

    private static int createTenant(String[] args, Map<String, String> env, PrintStream out) throws SQLException {
        Map<String, String> options = options(args, Set.of("--name", "--admin-email"));
        String name = options.get("--name");
        String email = options.get("--admin-email");
        if (name == null || email == null) {
            throw new UsageException("create-tenant needs --name and --admin-email");
        }
        String password = Provisioning.temporaryPassword();
        Provisioning.Created created;
        try (Connection c = DriverManager.getConnection(required(env, "SMARTVPN_DB_URL"),
                required(env, "SMARTVPN_DB_OWNER_USER"), env.getOrDefault("SMARTVPN_DB_OWNER_PASSWORD", ""))) {
            created = Provisioning.createTenant(c, name, email, password, Instant.now());
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        } catch (SQLException e) {
            if (UNDEFINED_TABLE.equals(e.getSQLState())) {
                throw new IllegalStateException("The database has no Smart VPN schema yet. Run migrate first.");
            }
            throw e;
        }
        out.println("Tenant created: " + created.tenantId());
        out.println("Owner: " + Provisioning.normalizeEmail(email));
        out.println("Temporary password (shown once, must be changed at first sign-in): " + password);
        return 0;
    }

    /**
     * For a console user who lost their authenticator or password and has no other owner in their
     * tenant to reset them. Check who is asking before running it: it hands over the account.
     */
    private static int resetUser(String[] args, Map<String, String> env, PrintStream out) throws SQLException {
        Map<String, String> options = options(args, Set.of("--email"));
        String email = options.get("--email");
        if (email == null) {
            throw new UsageException("reset-user needs --email");
        }
        String password = Provisioning.temporaryPassword();
        Provisioning.Reset reset;
        try (Connection c = DriverManager.getConnection(required(env, "SMARTVPN_DB_URL"),
                required(env, "SMARTVPN_DB_OWNER_USER"), env.getOrDefault("SMARTVPN_DB_OWNER_PASSWORD", ""))) {
            reset = Provisioning.resetSignIn(c, email, password, Instant.now());
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        } catch (SQLException e) {
            if (UNDEFINED_TABLE.equals(e.getSQLState())) {
                throw new IllegalStateException("The database has no Smart VPN schema yet. Run migrate first.");
            }
            throw e;
        }
        out.println("Sign-in reset: " + reset.email() + " (tenant " + reset.tenantId() + ")");
        out.println("Their sessions have ended, and two-step sign-in must be set up again.");
        out.println("Temporary password (shown once, must be changed at first sign-in): " + password);
        return 0;
    }

    private static Map<String, String> options(String[] args, Set<String> allowed) {
        Map<String, String> options = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i += 2) {
            if (!allowed.contains(args[i]) || i + 1 >= args.length || options.containsKey(args[i])) {
                throw new UsageException("unexpected argument: " + args[i]);
            }
            options.put(args[i], args[i + 1]);
        }
        return options;
    }

    private static String required(Map<String, String> env, String name) {
        String value = env.get(name);
        if (value == null || value.isBlank()) {
            throw new UsageException("the environment variable " + name + " is not set");
        }
        return value;
    }

    private static void usage(PrintStream out) {
        out.println("""
                Operator commands (settings come from the environment):
                  migrate                                         apply migrations, set up the API's limited role
                  create-tenant --name NAME --admin-email EMAIL   create a tenant and its first owner
                  reset-user --email EMAIL                        new temporary password; two-step sign-in set up again
                  create-signing-key --out FILE                   make Cloud's online signing key; prints its public key
                Environment: SMARTVPN_DB_URL, SMARTVPN_DB_OWNER_USER, SMARTVPN_DB_OWNER_PASSWORD,
                             SMARTVPN_DB_API_USER and SMARTVPN_DB_API_PASSWORD (migrate only)""");
    }

    private static final class UsageException extends RuntimeException {

        UsageException(String message) {
            super(message);
        }
    }
}
