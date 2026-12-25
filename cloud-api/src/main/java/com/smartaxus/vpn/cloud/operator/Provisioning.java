package com.smartaxus.vpn.cloud.operator;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Locale;
import java.util.UUID;

import org.springframework.security.crypto.factory.PasswordEncoderFactories;

/**
 * Creates tenants and their first owner, and resets a console user's sign-in. There is no public
 * sign-up, and the running API's database role cannot create tenants: an operator does it, with the
 * schema owner's connection, and it is recorded in the audit log. Once a tenant exists, its owners
 * add further console users in the console (D-SVPN-020).
 */
public final class Provisioning {

    private static final String PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    private static final int TEMPORARY_PASSWORD_LENGTH = 20;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String UNIQUE_VIOLATION = "23505";

    private Provisioning() {
    }

    public record Created(UUID tenantId, UUID adminId) {
    }

    /** A random first password. The administrator must replace it at first sign-in. */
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

    /** Creates a tenant and its first owner in one transaction. */
    public static Created createTenant(Connection c, String tenantName, String adminEmail, String password,
            Instant now) throws SQLException {
        String name = tenantName == null ? "" : tenantName.strip();
        if (name.isEmpty() || name.length() > 100) {
            throw new IllegalArgumentException("The tenant name must have 1 to 100 characters.");
        }
        boolean auto = c.getAutoCommit();
        c.setAutoCommit(false);
        try {
            UUID tenantId;
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO tenants (name, created_at) VALUES (?, ?) RETURNING id")) {
                ps.setString(1, name);
                ps.setObject(2, now.atOffset(ZoneOffset.UTC));
                try (ResultSet rs = ps.executeQuery()) {
                    rs.next();
                    tenantId = rs.getObject(1, UUID.class);
                }
            }
            audit(c, now, tenantId, "TENANT_CREATED", "TENANT", tenantId);
            UUID adminId = createAdmin(c, tenantId, adminEmail, password, "OWNER", now);
            c.commit();
            return new Created(tenantId, adminId);
        } catch (SQLException | RuntimeException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(auto);
        }
    }

    /** Adds a console user to a tenant, with role {@code OWNER}, {@code ADMIN}, {@code AUDITOR} or {@code VIEWER}. */
    public static UUID createAdmin(Connection c, UUID tenantId, String email, String password, String role,
            Instant now) throws SQLException {
        String hash = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(password);
        UUID adminId;
        try (PreparedStatement ps = c.prepareStatement("""
                INSERT INTO admin_users (tenant_id, email, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?) RETURNING id""")) {
            ps.setObject(1, tenantId);
            ps.setString(2, normalizeEmail(email));
            ps.setString(3, hash);
            ps.setString(4, role);
            ps.setObject(5, now.atOffset(ZoneOffset.UTC));
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                adminId = rs.getObject(1, UUID.class);
            }
        } catch (SQLException e) {
            // The email is the only value in this row that can already be there (the id is generated).
            if (UNIQUE_VIOLATION.equals(e.getSQLState())) {
                throw new IllegalStateException("A console user with this email already exists. Nothing was created.");
            }
            throw e;
        }
        audit(c, now, tenantId, "ADMIN_CREATED", "ADMIN_USER", adminId);
        return adminId;
    }

    /** The console user whose sign-in was reset. */
    public record Reset(UUID tenantId, UUID userId, String email) {
    }

    /**
     * Gives a console user a new temporary password and removes their two-step sign-in, so they set
     * both up again at their next sign-in, and ends their sessions. For a user who lost their
     * authenticator and has no other owner in their tenant to reset them (D-SVPN-020).
     */
    public static Reset resetSignIn(Connection c, String email, String password, Instant now) throws SQLException {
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
                    RETURNING tenant_id, id, email""")) {
                ps.setString(1, hash);
                ps.setString(2, normalizeEmail(email));
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        throw new IllegalStateException("No console user has this email. Nothing was changed.");
                    }
                    reset = new Reset(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3));
                }
            }
            audit(c, now, reset.tenantId(), "CONSOLE_USER_SIGN_IN_RESET", "ADMIN_USER", reset.userId());
            c.commit();
            return reset;
        } catch (SQLException | RuntimeException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(auto);
        }
    }

    private static void audit(Connection c, Instant now, UUID tenantId, String action, String targetType,
            UUID targetId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("""
                INSERT INTO audit_events (occurred_at, tenant_id, actor_type, action, target_type, target_id, outcome)
                VALUES (?, ?, 'OPERATOR', ?, ?, ?, 'SUCCESS')""")) {
            ps.setObject(1, now.atOffset(ZoneOffset.UTC));
            ps.setObject(2, tenantId);
            ps.setString(3, action);
            ps.setString(4, targetType);
            ps.setObject(5, targetId);
            ps.executeUpdate();
        }
    }
}
