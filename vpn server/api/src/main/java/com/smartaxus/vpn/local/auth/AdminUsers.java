package com.smartaxus.vpn.local.auth;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.smartaxus.vpn.local.common.Sql;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
class AdminUsers {

    private static final String SELECT = """
            SELECT id, email, password_hash, must_change_password, role, enabled, mfa_secret, mfa_confirmed_at,
                   mfa_last_step, session_epoch
            FROM admin_users
            """;

    private static final RowMapper<AdminUser> ROW = (rs, n) -> new AdminUser(Sql.uuid(rs, "id"),
            rs.getString("email"), rs.getString("password_hash"), rs.getBoolean("must_change_password"),
            AdminRole.valueOf(rs.getString("role")), rs.getBoolean("enabled"), rs.getBytes("mfa_secret"),
            Sql.instant(rs, "mfa_confirmed_at"), rs.getObject("mfa_last_step", Long.class),
            rs.getInt("session_epoch"));

    private final JdbcClient jdbc;

    AdminUsers(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    Optional<AdminUser> findByEmail(String email) {
        return jdbc.sql(SELECT + "WHERE email = :email").param("email", email).query(ROW).optional();
    }

    Optional<AdminUser> findById(UUID id) {
        return jdbc.sql(SELECT + "WHERE id = :id").param("id", id).query(ROW).optional();
    }

    /** Marks a one-time code's time step as used. False if that step, or a later one, was used already. */
    boolean recordMfaStep(UUID id, long step) {
        return jdbc.sql("""
                        UPDATE admin_users SET mfa_last_step = :step
                        WHERE id = :id AND (mfa_last_step IS NULL OR mfa_last_step < :step)
                        """)
                .param("id", id).param("step", step).update() == 1;
    }

    /** Stores a new, not yet confirmed one-time-code secret. False if one is already confirmed. */
    boolean storePendingMfa(UUID id, byte[] encryptedSecret) {
        return jdbc.sql("""
                        UPDATE admin_users SET mfa_secret = :secret, mfa_last_step = NULL
                        WHERE id = :id AND mfa_confirmed_at IS NULL
                        """)
                .param("id", id).param("secret", encryptedSecret).update() == 1;
    }

    boolean confirmMfa(UUID id, long step, Instant now) {
        return jdbc.sql("""
                        UPDATE admin_users SET mfa_confirmed_at = :now, mfa_last_step = :step
                        WHERE id = :id AND mfa_confirmed_at IS NULL AND mfa_secret IS NOT NULL
                        """)
                .param("id", id).param("step", step).param("now", Sql.ts(now)).update() == 1;
    }

    /** Sets a new password and ends every session of the user. Returns the new session epoch. */
    int changePassword(UUID id, String passwordHash) {
        return jdbc.sql("""
                        UPDATE admin_users
                        SET password_hash = :hash, must_change_password = false, session_epoch = session_epoch + 1
                        WHERE id = :id
                        RETURNING session_epoch
                        """)
                .param("id", id).param("hash", passwordHash).query(Integer.class).single();
    }
}
