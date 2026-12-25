package com.smartaxus.vpn.cloud.auth;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.operator.Provisioning;
import org.postgresql.util.PSQLException;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The console users of a tenant (D-SVPN-020): who may sign in to the console, and with which role.
 *
 * <ul>
 * <li>Everything is limited to the signed-in user's tenant. Another tenant's user answers exactly
 * like one that does not exist.</li>
 * <li>A new user, and a user whose sign-in was reset, gets a random temporary password that is
 * returned once and stored only as a hash. It opens nothing but the first-sign-in setup: a new
 * password, then two-step sign-in. The database lets the API insert no user that skips this.</li>
 * <li>Nobody changes, disables or resets their own account here, so no one locks themselves out by
 * mistake or quietly raises their own role. Their own password is changed on the account page.</li>
 * <li>A tenant always keeps an enabled owner. A database trigger enforces it, also when two owners
 * act at the same moment.</li>
 * <li>Changing a role, disabling a user or resetting their sign-in ends that user's sessions at
 * their next request ({@link SessionGuardFilter}).</li>
 * </ul>
 */
@Service
public class ConsoleUserService {

    private static final String TARGET = "ADMIN_USER";
    private static final int MAX_USERS = 500;
    /** The message of the trigger that keeps an owner (V3__console_roles.sql). */
    private static final String KEEP_AN_OWNER = "must keep at least one enabled owner";
    private static final String CHECK_VIOLATION = "23514";

    private static final String SELECT = """
            SELECT id, email, role, enabled, mfa_confirmed_at IS NOT NULL AS mfa_enabled, must_change_password,
                   created_at, created_by
            FROM admin_users
            """;

    private static final RowMapper<View> ROW = (rs, n) -> new View(Sql.uuid(rs, "id"), rs.getString("email"),
            AdminRole.valueOf(rs.getString("role")), rs.getBoolean("enabled"), rs.getBoolean("mfa_enabled"),
            rs.getBoolean("must_change_password"), Sql.instant(rs, "created_at"), Sql.uuid(rs, "created_by"));

    private final JdbcClient jdbc;
    private final PasswordEncoder encoder;
    private final AuditLog audit;
    private final Clock clock;
    private final TransactionTemplate tx;

    public ConsoleUserService(JdbcClient jdbc, PasswordEncoder encoder, AuditLog audit, Clock clock,
            PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.encoder = encoder;
        this.audit = audit;
        this.clock = clock;
        this.tx = new TransactionTemplate(transactions);
    }

    /**
     * A console user as the console shows them. Never a password hash or a two-step sign-in secret.
     *
     * @param createdBy the console user who added them, or null when an operator command did
     */
    public record View(UUID id, String email, AdminRole role, boolean enabled, boolean mfaEnabled,
            boolean mustChangePassword, Instant createdAt, UUID createdBy) {
    }

    /** A user with the temporary password for their first sign-in: the only time it leaves the server. */
    public record WithPassword(View user, String temporaryPassword) {

        @Override
        public String toString() {
            return "WithPassword[user=" + user.id() + ", temporaryPassword=REDACTED]";
        }
    }

    public List<View> list(AdminPrincipal admin) {
        return jdbc.sql(SELECT + "WHERE tenant_id = :tenantId ORDER BY created_at, id LIMIT " + MAX_USERS)
                .param("tenantId", admin.tenantId()).query(ROW).list();
    }

    public WithPassword create(AdminPrincipal admin, String emailInput, String roleInput) {
        String email;
        try {
            email = Provisioning.normalizeEmail(emailInput);
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("validation_failed", "Enter a valid email address.");
        }
        AdminRole role = role(roleInput);
        String temporary = Provisioning.temporaryPassword();
        String hash = encoder.encode(temporary);
        try {
            View created = tx.execute(status -> {
                UUID id = jdbc.sql("""
                                INSERT INTO admin_users (tenant_id, email, password_hash, role, created_at, created_by)
                                VALUES (:tenantId, :email, :hash, :role, :now, :by)
                                RETURNING id
                                """)
                        .param("tenantId", admin.tenantId())
                        .param("email", email)
                        .param("hash", hash)
                        .param("role", role.name())
                        .param("now", Sql.ts(clock.instant()))
                        .param("by", admin.userId())
                        .query(UUID.class).single();
                audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                        AuditAction.CONSOLE_USER_CREATED, TARGET, id).with(Map.of("role", role.name())));
                return find(admin.tenantId(), id, false);
            });
            return new WithPassword(created, temporary);
        } catch (DuplicateKeyException e) {
            // Emails are unique across all tenants, because sign-in asks for nothing else. The answer
            // says only that this email cannot be used, never where it is used.
            audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                    AuditAction.CONSOLE_USER_CREATED, TARGET, null, "email_unavailable"));
            throw ApiException.conflict("email_unavailable", "This email cannot be used for a new console user.");
        }
    }

    public View changeRole(AdminPrincipal admin, UUID id, String roleInput) {
        AdminRole role = role(roleInput);
        return change(admin, id, AuditAction.CONSOLE_USER_ROLE_CHANGED, current -> {
            if (current.role() == role) {
                throw ApiException.conflict("no_change", "This user already has that role.");
            }
            jdbc.sql("UPDATE admin_users SET role = :role WHERE id = :id AND tenant_id = :tenantId")
                    .param("role", role.name()).param("id", id).param("tenantId", admin.tenantId()).update();
            return Map.of("from", current.role().name(), "to", role.name());
        });
    }

    public View disable(AdminPrincipal admin, UUID id) {
        return setEnabled(admin, id, false, AuditAction.CONSOLE_USER_DISABLED);
    }

    public View enable(AdminPrincipal admin, UUID id) {
        return setEnabled(admin, id, true, AuditAction.CONSOLE_USER_ENABLED);
    }

    /**
     * A new temporary password, and two-step sign-in removed: at their next sign-in the user sets
     * both up again, as at their first. Every session of the user ends.
     */
    public WithPassword resetSignIn(AdminPrincipal admin, UUID id) {
        String temporary = Provisioning.temporaryPassword();
        String hash = encoder.encode(temporary);
        View after = change(admin, id, AuditAction.CONSOLE_USER_SIGN_IN_RESET, current -> {
            jdbc.sql("""
                            UPDATE admin_users
                            SET password_hash = :hash, must_change_password = true, mfa_secret = NULL,
                                mfa_confirmed_at = NULL, mfa_last_step = NULL, session_epoch = session_epoch + 1
                            WHERE id = :id AND tenant_id = :tenantId
                            """)
                    .param("hash", hash).param("id", id).param("tenantId", admin.tenantId()).update();
            return Map.of();
        });
        return new WithPassword(after, temporary);
    }

    private View setEnabled(AdminPrincipal admin, UUID id, boolean enabled, AuditAction action) {
        return change(admin, id, action, current -> {
            if (current.enabled() == enabled) {
                throw ApiException.conflict("no_change", enabled ? "This user is already enabled."
                        : "This user is already disabled.");
            }
            jdbc.sql("UPDATE admin_users SET enabled = :enabled WHERE id = :id AND tenant_id = :tenantId")
                    .param("enabled", enabled).param("id", id).param("tenantId", admin.tenantId()).update();
            return Map.of();
        });
    }

    /** What a change does to a user who is locked for it. Returns the audit details. */
    private interface Change {
        Map<String, String> apply(View current);
    }

    /**
     * Runs a change to another user of the same tenant in one transaction, with the user's row locked
     * so two changes to the same user happen one after the other, and audits it.
     */
    private View change(AdminPrincipal admin, UUID id, AuditAction action, Change change) {
        if (id.equals(admin.userId())) {
            audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(), action,
                    TARGET, id, "own_account"));
            throw ApiException.conflict("own_account",
                    "You cannot change your own role, access or sign-in here. Ask another owner.");
        }
        try {
            return tx.execute(status -> {
                View current = find(admin.tenantId(), id, true);
                Map<String, String> details = change.apply(current);
                audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(), action, TARGET,
                        id).with(details));
                return find(admin.tenantId(), id, false);
            });
        } catch (DataAccessException e) {
            if (!keepsAnOwner(e)) {
                throw e;
            }
            audit.recordIndependently(AuditRecord.failure(admin.tenantId(), ActorType.ADMIN, admin.userId(), action,
                    TARGET, id, "last_owner"));
            throw ApiException.conflict("last_owner",
                    "This is the only enabled owner. Make another user an owner first.");
        }
    }

    private View find(UUID tenantId, UUID id, boolean lock) {
        return jdbc.sql(SELECT + "WHERE id = :id AND tenant_id = :tenantId" + (lock ? " FOR UPDATE" : ""))
                .param("id", id).param("tenantId", tenantId).query(ROW).optional()
                .orElseThrow(ApiException::notFound);
    }

    private static AdminRole role(String input) {
        try {
            return AdminRole.valueOf(input == null ? "" : input.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("validation_failed", "The role must be OWNER, ADMIN, AUDITOR or VIEWER.");
        }
    }

    /** True when the database refused the change because the tenant would have no enabled owner left. */
    private static boolean keepsAnOwner(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof PSQLException p && CHECK_VIOLATION.equals(p.getSQLState())) {
                boolean namedConstraint = p.getServerErrorMessage() != null
                        && "admin_users_keep_an_owner".equals(p.getServerErrorMessage().getConstraint());
                return namedConstraint || String.valueOf(p.getMessage()).contains(KEEP_AN_OWNER);
            }
            if (t instanceof SQLException s && s.getNextException() != null && keepsAnOwner(s.getNextException())) {
                return true;
            }
        }
        return false;
    }
}
