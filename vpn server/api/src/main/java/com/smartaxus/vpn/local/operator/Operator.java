package com.smartaxus.vpn.local.operator;

import java.io.PrintStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import com.smartaxus.vpn.local.db.DatabaseMigrator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Commands an operator runs on the Local Server with the database owner's credentials, outside the
 * running API:
 *
 * <pre>
 * migrate                 apply migrations, set up the API's limited role
 * create-owner --email E  create the first local user, an owner
 * reset-user --email E    new temporary password, two-step sign-in set up again
 * </pre>
 *
 * Settings come from the environment, never from the command line, so passwords do not appear in the
 * process list or the shell history: SMARTVPN_DB_URL, SMARTVPN_DB_OWNER_USER,
 * SMARTVPN_DB_OWNER_PASSWORD and, for migrate, SMARTVPN_DB_API_USER and SMARTVPN_DB_API_PASSWORD.
 */
public final class Operator {

    private static final Set<String> COMMANDS = Set.of("migrate", "create-owner", "reset-user", "help");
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
                case "create-owner" -> createOwner(args, env, out);
                case "reset-user" -> resetUser(args, env, out);
                default -> {
                    usage(out);
                    yield 0;
                }
            };
        } catch (UsageException e) {
            err.println("error: " + e.getMessage());
            usage(err);
            return 2;
        } catch (SQLException | RuntimeException e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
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

    /**
     * Creates the first local user, an owner, on a newly installed Local Server, and prints a
     * temporary password once. At first sign-in the owner must replace it and set up an authenticator
     * app before anything else is allowed.
     */
    private static int createOwner(String[] args, Map<String, String> env, PrintStream out) throws SQLException {
        Map<String, String> options = options(args, Set.of("--email"));
        String email = options.get("--email");
        if (email == null) {
            throw new UsageException("create-owner needs --email");
        }
        String normalized;
        try {
            normalized = Provisioning.normalizeEmail(email);
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
        String password = Provisioning.temporaryPassword();
        try (Connection c = ownerConnection(env)) {
            Provisioning.createFirstOwner(c, normalized, password, Instant.now());
        } catch (SQLException e) {
            throw schemaMissing(e);
        }
        out.println("Owner created: " + normalized);
        out.println("Temporary password (shown once, must be changed at first sign-in): " + password);
        return 0;
    }

    /**
     * For a local user who lost their authenticator or password and has no other owner to reset
     * them. Check who is asking before running it: it hands over the account.
     */
    private static int resetUser(String[] args, Map<String, String> env, PrintStream out) throws SQLException {
        Map<String, String> options = options(args, Set.of("--email"));
        String email = options.get("--email");
        if (email == null) {
            throw new UsageException("reset-user needs --email");
        }
        String password = Provisioning.temporaryPassword();
        Provisioning.Reset reset;
        try (Connection c = ownerConnection(env)) {
            reset = Provisioning.resetSignIn(c, email, password, Instant.now());
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        } catch (SQLException e) {
            throw schemaMissing(e);
        }
        out.println("Sign-in reset: " + reset.email());
        out.println("Their sessions have ended, and two-step sign-in must be set up again.");
        out.println("Temporary password (shown once, must be changed at first sign-in): " + password);
        return 0;
    }

    private static Connection ownerConnection(Map<String, String> env) throws SQLException {
        return DriverManager.getConnection(required(env, "SMARTVPN_DB_URL"), required(env, "SMARTVPN_DB_OWNER_USER"),
                env.getOrDefault("SMARTVPN_DB_OWNER_PASSWORD", ""));
    }

    /** A plainer message when the schema is missing; any other database error as it is. */
    private static SQLException schemaMissing(SQLException e) {
        if (UNDEFINED_TABLE.equals(e.getSQLState())) {
            throw new IllegalStateException("The database has no Smart VPN Local Server schema yet. Run migrate first.");
        }
        return e;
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
                  migrate                  apply migrations, set up the API's limited role
                  create-owner --email E   create the first local user, an owner; prints a temporary password once
                  reset-user --email E     new temporary password; two-step sign-in set up again
                Environment: SMARTVPN_DB_URL, SMARTVPN_DB_OWNER_USER, SMARTVPN_DB_OWNER_PASSWORD,
                             SMARTVPN_DB_API_USER and SMARTVPN_DB_API_PASSWORD (migrate only)""");
    }

    private static final class UsageException extends RuntimeException {

        UsageException(String message) {
            super(message);
        }
    }
}
