package com.smartaxus.vpn.local.operator;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

import org.springframework.security.crypto.factory.PasswordEncoderFactories;

/**
 * Creates the Local Server's first owner and resets a local user's sign-in, with the schema owner's
 * connection, outside the running API. Both are recorded in the audit log with actor type OPERATOR.
 * Once the first owner exists, owners add further local users in the dashboard (D-SVPN-023).
 */
public final class Provisioning {

    private static final String PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    private static final int TEMPORARY_PASSWORD_LENGTH = 20;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String UNIQUE_VIOLATION = "23505";
    private static final Set<String> ROLES = Set.of("OWNER", "ADMIN", "AUDITOR", "VIEWER");
    private static final String TARGET = "LOCAL_USER";

    private Provisioning() {
    }

    /** A random first password. The user must replace it at first sign-in. */
    public static String temporaryPassword() {
        StringBuilder sb = new StringBuilder(TEMPORARY_PASSWORD_LENGTH);
        for (int i = 0; i < TEMPORARY_PASSWORD_LENGTH; i++) {
            sb.append(PASSWORD_ALPHABET.charAt(RANDOM.nextInt(PASSWORD_ALPHABET.length())));
        }
        return sb.toString();
    }

    public static String normalizeEmail(String email) {
        String e = email == null ? "" : email.strip().toLowerCase(Locale.ROOT);
        if (e.length() < 3 || e.length() > 254 || !e.matches("[^@\\s]+@[^@\\s]+")) {
            throw new IllegalArgumentException("Not an email address.");
        }
        return e;
    }

    /**
     * Creates the first local user, an owner, on a server that has no local users yet. Refused when
     * any local user exists: more users are added by an owner in the dashboard, and a locked-out
     * user is helped with {@link #resetSignIn}.
     */
    public static UUID createFirstOwner(Connection c, String email, String password, Instant now)
            throws SQLException {
        String normalized = normalizeEmail(email);
        boolean auto = c.getAutoCommit();
        c.setAutoCommit(false);
        try {
            // Two create-owner commands at the same moment: the second waits here, then sees the first's owner.
            try (Statement st = c.createStatement()) {
                st.execute("LOCK TABLE admin_users IN SHARE ROW EXCLUSIVE MODE");
                try (ResultSet rs = st.executeQuery("SELECT EXISTS (SELECT 1 FROM admin_users)")) {
                    rs.next();
                    if (rs.getBoolean(1)) {
                        throw new IllegalStateException("This Local Server already has local users. create-owner only "
                                + "makes the first owner: an owner adds other users in the dashboard, and reset-user "
                                + "helps a locked-out user. Nothing was created.");
                    }
                }
            }
            UUID id = createUser(c, normalized, password, "OWNER", now);
            c.commit();
            return id;
        } catch (SQLException | RuntimeException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(auto);
        }
    }

    /**
     * Adds a local user with role {@code OWNER}, {@code ADMIN}, {@code AUDITOR} or {@code VIEWER}, who
     * must replace the password and set up two-step sign-in at first sign-in. Runs in the caller's
     * transaction.
     */
    public static UUID createUser(Connection c, String email, String password, String role, Instant now)
            throws SQLException {
        if (!ROLES.contains(role)) {
            throw new IllegalArgumentException("The role must be OWNER, ADMIN, AUDITOR or VIEWER.");
        }
        String hash = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(password);
        UUID id;
        try (PreparedStatement ps = c.prepareStatement("""
                INSERT INTO admin_users (email, password_hash, role, created_at)
                VALUES (?, ?, ?, ?) RETURNING id""")) {
            ps.setString(1, normalizeEmail(email));
            ps.setString(2, hash);
            ps.setString(3, role);
            ps.setObject(4, now.atOffset(ZoneOffset.UTC));
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                id = rs.getObject(1, UUID.class);
            }
        } catch (SQLException e) {
            // The email is the only value in this row that can already be there (the id is generated).
            if (UNIQUE_VIOLATION.equals(e.getSQLState())) {
                throw new IllegalStateException("A local user with this email already exists. Nothing was created.");
            }
            throw e;
        }
        audit(c, now, "LOCAL_USER_CREATED", id, "{\"role\": \"" + role + "\"}");
        return id;
    }

    /** The local user whose sign-in was reset. */
    public record Reset(UUID userId, String email) {
    }

    /**
     * Gives a local user a new temporary password and removes their two-step sign-in, so they set
     * both up again at their next sign-in, and ends their sessions. For a user who lost their
     * authenticator and has no other owner to reset them.
     */
    public static Reset resetSignIn(Connection c, String email, String password, Instant now) throws SQLException {
        String normalized = normalizeEmail(email);
        String hash = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(password);
        boolean auto = c.getAutoCommit();
        c.setAutoCommit(false);
        try {
            Reset reset;
            try (PreparedStatement ps = c.prepareStatement("""
                    UPDATE admin_users
                    SET password_hash = ?, must_change_password = true, mfa_secret = NULL, mfa_confirmed_at = NULL,
                        mfa_last_step = NULL, session_epoch = session_epoch + 1
                    WHERE email = ?
                    RETURNING id, email""")) {
                ps.setString(1, hash);
                ps.setString(2, normalized);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        throw new IllegalStateException("No local user has this email. Nothing was changed.");
                    }
                    reset = new Reset(rs.getObject(1, UUID.class), rs.getString(2));
                }
            }
            audit(c, now, "LOCAL_USER_SIGN_IN_RESET", reset.userId(), "{}");
            c.commit();
            return reset;
        } catch (SQLException | RuntimeException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(auto);
        }
    }

    private static void audit(Connection c, Instant now, String action, UUID targetId, String details)
            throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("""
                INSERT INTO audit_events (occurred_at, actor_type, action, target_type, target_id, outcome, details)
                VALUES (?, 'OPERATOR', ?, ?, ?, 'SUCCESS', CAST(? AS jsonb))""")) {
            ps.setObject(1, now.atOffset(ZoneOffset.UTC));
            ps.setString(2, action);
            ps.setString(3, TARGET);
            ps.setObject(4, targetId);
            ps.setString(5, details);
            ps.executeUpdate();
        }
    }
}
