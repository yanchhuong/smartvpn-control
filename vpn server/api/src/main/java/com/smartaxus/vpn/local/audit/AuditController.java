package com.smartaxus.vpn.local.audit;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.local.auth.Access;
import com.smartaxus.vpn.local.auth.Permission;
import com.smartaxus.vpn.local.common.Sql;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The Local Server's audit log, newest first. Everything on this server belongs to its one company,
 * so every line is shown, including sign-in attempts with an unknown email.
 */
@RestController
@RequestMapping("/api/v1/audit-events")
class AuditController {

    private static final int MAX_LIMIT = 200;

    private final JdbcClient jdbc;
    private final JsonMapper json;

    AuditController(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    record Event(long seq, UUID id, Instant occurredAt, String actorType, UUID actorId, String action,
            String targetType, UUID targetId, String outcome, String reason, JsonNode details) {
    }

    /**
     * @param limit how many events at most (1 to 200)
     * @param before only events older than this one's {@code seq}, to read further back
     */
    @Access(Permission.AUDIT_READ)
    @GetMapping
    List<Event> list(@RequestParam(defaultValue = "50") int limit, @RequestParam(required = false) Long before) {
        return jdbc.sql("""
                        SELECT seq, id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome,
                               reason, details::text AS details
                        FROM audit_events
                        WHERE seq < :before
                        ORDER BY seq DESC
                        LIMIT :limit
                        """)
                .param("before", before == null ? Long.MAX_VALUE : before)
                .param("limit", Math.max(1, Math.min(MAX_LIMIT, limit)))
                .query((rs, n) -> new Event(rs.getLong("seq"), Sql.uuid(rs, "id"), Sql.instant(rs, "occurred_at"),
                        rs.getString("actor_type"), Sql.uuid(rs, "actor_id"), rs.getString("action"),
                        rs.getString("target_type"), Sql.uuid(rs, "target_id"), rs.getString("outcome"),
                        rs.getString("reason"), json.readTree(rs.getString("details"))))
                .list();
    }
}
