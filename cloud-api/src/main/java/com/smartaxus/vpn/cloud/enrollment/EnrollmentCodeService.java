package com.smartaxus.vpn.cloud.enrollment;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.cloud.auth.AdminPrincipal;
import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Enrollment codes of a tenant. A code is single-use, short-lived, bound to the tenant of the
 * administrator who made it, shown once when it is made, and stored only as a hash. It has a kind
 * (D-SVPN-024): a device code enrolls a device, a server code registers a Local Server, and neither
 * works for the other.
 */
@Service
public class EnrollmentCodeService {

    private static final String TARGET = "ENROLLMENT_CODE";

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final CloudProperties.Enrollment settings;
    private final TransactionTemplate tx;

    public EnrollmentCodeService(JdbcClient jdbc, AuditLog audit, Clock clock, CloudProperties properties,
            PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.settings = properties.enrollment();
        this.tx = new TransactionTemplate(transactions);
    }

    /** A new code. The only time the code itself leaves the server. */
    public record Created(UUID id, String code, String label, EnrollmentCodeKind kind, Instant createdAt,
            Instant expiresAt) {

        @Override
        public String toString() {
            return "Created[id=" + id + ", kind=" + kind + ", code=REDACTED]";
        }
    }

    /** A code as listed afterwards: never the code or its hash. */
    public record View(UUID id, String label, EnrollmentCodeKind kind, String status, Instant createdAt,
            Instant expiresAt, Instant usedAt, Instant revokedAt) {
    }

    /** A code that was just used: which code, and whose. */
    public record Redeemed(UUID id, UUID tenantId) {
    }

    /** Why a code could not be used, for the audit log. {@code tenantId} is null for an unknown code. */
    public record Refusal(UUID id, UUID tenantId, String reason) {
    }

    public Created create(AdminPrincipal admin, String labelInput, EnrollmentCodeKind kindInput) {
        EnrollmentCodeKind kind = kindInput == null ? EnrollmentCodeKind.DEVICE : kindInput;
        String label = labelInput == null || labelInput.isBlank() ? null : labelInput.strip();
        if (label != null && label.length() > 100) {
            throw ApiException.badRequest("validation_failed", "The label must have at most 100 characters.");
        }
        Instant now = clock.instant();
        Instant expires = now.plus(settings.codeTtl());
        String code = EnrollmentCodes.generate();
        UUID id = tx.execute(status -> {
            UUID created = jdbc.sql("""
                            INSERT INTO enrollment_codes (tenant_id, code_hash, label, kind, created_by, created_at,
                                                          expires_at)
                            VALUES (:tenantId, :hash, CAST(:label AS text), :kind, :by, :now, :expires)
                            RETURNING id
                            """)
                    .param("tenantId", admin.tenantId())
                    .param("hash", EnrollmentCodes.hash(code))
                    .param("label", label)
                    .param("kind", kind.name())
                    .param("by", admin.userId())
                    .param("now", Sql.ts(now))
                    .param("expires", Sql.ts(expires))
                    .query(UUID.class).single();
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                    AuditAction.ENROLLMENT_CODE_CREATED, TARGET, created).with(Map.of("kind", kind.name())));
            return created;
        });
        return new Created(id, EnrollmentCodes.display(code), label, kind, now, expires);
    }

    public List<View> list(AdminPrincipal admin) {
        Instant now = clock.instant();
        return jdbc.sql("""
                        SELECT id, label, kind, created_at, expires_at, used_at, revoked_at
                        FROM enrollment_codes
                        WHERE tenant_id = :tenantId
                        ORDER BY created_at DESC, id
                        LIMIT 200
                        """)
                .param("tenantId", admin.tenantId())
                .query((rs, n) -> {
                    Instant expiresAt = Sql.instant(rs, "expires_at");
                    Instant usedAt = Sql.instant(rs, "used_at");
                    Instant revokedAt = Sql.instant(rs, "revoked_at");
                    String status = usedAt != null ? "USED" : revokedAt != null ? "REVOKED"
                            : !expiresAt.isAfter(now) ? "EXPIRED" : "ACTIVE";
                    return new View(Sql.uuid(rs, "id"), rs.getString("label"),
                            EnrollmentCodeKind.valueOf(rs.getString("kind")), status, Sql.instant(rs, "created_at"),
                            expiresAt, usedAt, revokedAt);
                })
                .list();
    }

    public void revoke(AdminPrincipal admin, UUID id) {
        tx.executeWithoutResult(status -> {
            int changed = jdbc.sql("""
                            UPDATE enrollment_codes SET revoked_at = :now, revoked_by = :by
                            WHERE id = :id AND tenant_id = :tenantId AND used_at IS NULL AND revoked_at IS NULL
                            """)
                    .param("id", id)
                    .param("tenantId", admin.tenantId())
                    .param("by", admin.userId())
                    .param("now", Sql.ts(clock.instant()))
                    .update();
            if (changed == 0) {
                boolean exists = jdbc.sql("SELECT 1 FROM enrollment_codes WHERE id = :id AND tenant_id = :tenantId")
                        .param("id", id).param("tenantId", admin.tenantId()).query(Integer.class).optional()
                        .isPresent();
                if (!exists) {
                    throw ApiException.notFound();
                }
                throw ApiException.conflict("code_not_active", "This code was already used or revoked.");
            }
            audit.record(AuditRecord.success(admin.tenantId(), ActorType.ADMIN, admin.userId(),
                    AuditAction.ENROLLMENT_CODE_REVOKED, TARGET, id));
        });
    }

    /** Uses a device code: {@link #redeem(byte[], EnrollmentCodeKind, Instant)} for {@code DEVICE}. */
    public Optional<Redeemed> redeem(byte[] codeHash, Instant now) {
        return redeem(codeHash, EnrollmentCodeKind.DEVICE, now);
    }

    /**
     * Uses a code of this kind, in one statement: of two requests with the same code, one gets it.
     * Empty when the code is unknown, of the other kind, used, revoked or expired, or its tenant is
     * not active. A code of the other kind is left unused.
     */
    public Optional<Redeemed> redeem(byte[] codeHash, EnrollmentCodeKind kind, Instant now) {
        return jdbc.sql("""
                        UPDATE enrollment_codes c SET used_at = :now
                        WHERE c.code_hash = :hash AND c.kind = :kind AND c.used_at IS NULL AND c.revoked_at IS NULL
                          AND c.expires_at > :now
                          AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id AND t.status = 'ACTIVE')
                        RETURNING c.id, c.tenant_id
                        """)
                .param("hash", codeHash)
                .param("kind", kind.name())
                .param("now", Sql.ts(now))
                .query((rs, n) -> new Redeemed(Sql.uuid(rs, "id"), Sql.uuid(rs, "tenant_id")))
                .optional();
    }

    /** Why a device code was refused: {@link #whyRefused(byte[], EnrollmentCodeKind, Instant)} for {@code DEVICE}. */
    public Refusal whyRefused(byte[] codeHash, Instant now) {
        return whyRefused(codeHash, EnrollmentCodeKind.DEVICE, now);
    }

    /** Why {@link #redeem} refused a code. Only for the audit log: the caller is told none of it. */
    public Refusal whyRefused(byte[] codeHash, EnrollmentCodeKind kind, Instant now) {
        return jdbc.sql("""
                        SELECT c.id, c.tenant_id, c.kind, c.used_at, c.revoked_at, c.expires_at,
                               t.status AS tenant_status
                        FROM enrollment_codes c JOIN tenants t ON t.id = c.tenant_id
                        WHERE c.code_hash = :hash
                        """)
                .param("hash", codeHash)
                .query((rs, n) -> {
                    String reason = !kind.name().equals(rs.getString("kind")) ? "code_wrong_kind"
                            : Sql.instant(rs, "used_at") != null ? "code_used"
                            : Sql.instant(rs, "revoked_at") != null ? "code_revoked"
                            : !Sql.instant(rs, "expires_at").isAfter(now) ? "code_expired"
                            : !"ACTIVE".equals(rs.getString("tenant_status")) ? "tenant_suspended" : "code_refused";
                    return new Refusal(Sql.uuid(rs, "id"), Sql.uuid(rs, "tenant_id"), reason);
                })
                .optional()
                .orElse(new Refusal(null, null, "code_unknown"));
    }
}
