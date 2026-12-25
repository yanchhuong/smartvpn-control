package com.smartaxus.vpn.cloud.audit;

import java.util.Map;
import java.util.UUID;

/**
 * One line of the audit log: who did what to which thing, in which tenant, and how it ended.
 *
 * <p>Never put a secret in {@code reason} or {@code details}: no enrollment code, password, one-time
 * code, token or key. IDs, counts and fixed words only.
 *
 * @param tenantId null only when no tenant is known (an enrollment attempt with an unknown code)
 * @param reason for a failure, a fixed word such as {@code code_expired}
 */
public record AuditRecord(UUID tenantId, ActorType actorType, UUID actorId, AuditAction action, String targetType,
        UUID targetId, Outcome outcome, String reason, Map<String, String> details) {

    public enum ActorType {
        ADMIN, DEVICE, SERVER, ANONYMOUS, OPERATOR, SYSTEM
    }

    public enum Outcome {
        SUCCESS, FAILURE
    }

    public AuditRecord {
        details = details == null ? Map.of() : Map.copyOf(details);
    }

    public static AuditRecord success(UUID tenantId, ActorType actorType, UUID actorId, AuditAction action,
            String targetType, UUID targetId) {
        return new AuditRecord(tenantId, actorType, actorId, action, targetType, targetId, Outcome.SUCCESS, null,
                null);
    }

    public static AuditRecord failure(UUID tenantId, ActorType actorType, UUID actorId, AuditAction action,
            String targetType, UUID targetId, String reason) {
        return new AuditRecord(tenantId, actorType, actorId, action, targetType, targetId, Outcome.FAILURE, reason,
                null);
    }

    public AuditRecord with(Map<String, String> moreDetails) {
        return new AuditRecord(tenantId, actorType, actorId, action, targetType, targetId, outcome, reason,
                moreDetails);
    }
}
