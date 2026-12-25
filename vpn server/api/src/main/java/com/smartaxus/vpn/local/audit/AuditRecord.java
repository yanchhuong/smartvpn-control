package com.smartaxus.vpn.local.audit;

import java.util.Map;
import java.util.UUID;

/**
 * One line of the local audit log: who did what to which thing, and how it ended. The Local Server
 * belongs to one company, so a line names no tenant.
 *
 * <p>Never put a secret in {@code reason} or {@code details}: no password, one-time code, token or
 * key. IDs, counts and fixed words only.
 *
 * @param actorId null when the actor is not known (a sign-in with an unknown email) or is an operator
 * @param reason for a failure, a fixed word such as {@code bad_password}
 */
public record AuditRecord(ActorType actorType, UUID actorId, AuditAction action, String targetType, UUID targetId,
        Outcome outcome, String reason, Map<String, String> details) {

    public enum ActorType {
        ADMIN, ANONYMOUS, OPERATOR, SYSTEM
    }

    public enum Outcome {
        SUCCESS, FAILURE
    }

    public AuditRecord {
        details = details == null ? Map.of() : Map.copyOf(details);
    }

    public static AuditRecord success(ActorType actorType, UUID actorId, AuditAction action, String targetType,
            UUID targetId) {
        return new AuditRecord(actorType, actorId, action, targetType, targetId, Outcome.SUCCESS, null, null);
    }

    public static AuditRecord failure(ActorType actorType, UUID actorId, AuditAction action, String targetType,
            UUID targetId, String reason) {
        return new AuditRecord(actorType, actorId, action, targetType, targetId, Outcome.FAILURE, reason, null);
    }

    public AuditRecord with(Map<String, String> moreDetails) {
        return new AuditRecord(actorType, actorId, action, targetType, targetId, outcome, reason, moreDetails);
    }
}
