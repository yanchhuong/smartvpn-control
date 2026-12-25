package com.smartaxus.vpn.cloud.audit;

import java.time.Clock;

import com.smartaxus.vpn.cloud.common.Sql;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * Writes the audit log. The table is append-only: the database refuses UPDATE, DELETE and TRUNCATE,
 * and the API's role is granted only SELECT and INSERT.
 */
@Component
public class AuditLog {

    private final JdbcClient jdbc;
    private final JsonMapper json;
    private final Clock clock;
    private final TransactionTemplate ownTransaction;

    public AuditLog(JdbcClient jdbc, JsonMapper json, Clock clock, PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
        this.ownTransaction = new TransactionTemplate(transactions);
        this.ownTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /**
     * Records a change in the caller's transaction: the change and its audit line are committed
     * together, or neither is.
     */
    public void record(AuditRecord r) {
        insert(r);
    }

    /**
     * Records a refusal in a transaction of its own, so it is kept when the caller's transaction is
     * rolled back.
     */
    public void recordIndependently(AuditRecord r) {
        ownTransaction.executeWithoutResult(status -> insert(r));
    }

    private void insert(AuditRecord r) {
        jdbc.sql("""
                        INSERT INTO audit_events (occurred_at, tenant_id, actor_type, actor_id, action, target_type,
                                                  target_id, outcome, reason, details)
                        VALUES (:at, CAST(:tenantId AS uuid), :actorType, CAST(:actorId AS uuid), :action,
                                CAST(:targetType AS text), CAST(:targetId AS uuid), :outcome, CAST(:reason AS text),
                                CAST(:details AS jsonb))
                        """)
                .param("at", Sql.ts(clock.instant()))
                .param("tenantId", r.tenantId())
                .param("actorType", r.actorType().name())
                .param("actorId", r.actorId())
                .param("action", r.action().name())
                .param("targetType", r.targetType())
                .param("targetId", r.targetId())
                .param("outcome", r.outcome().name())
                .param("reason", r.reason())
                .param("details", json.writeValueAsString(r.details()))
                .update();
    }
}
