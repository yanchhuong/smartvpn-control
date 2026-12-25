package com.smartaxus.vpn.cloud.server;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

import com.smartaxus.vpn.cloud.common.Sql;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Remembers the ID of each server-signed request until that request has expired, so a captured
 * request cannot be sent again. In the database, so it holds across restarts and API instances.
 */
@Component
public class ServerNonceStore {

    private final JdbcClient jdbc;
    private final Clock clock;

    public ServerNonceStore(JdbcClient jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** True the first time this server uses this ID; false if it was used before. */
    public boolean remember(UUID serverId, String jti, Instant expiresAt) {
        return jdbc.sql("""
                        INSERT INTO server_request_nonces (server_id, jti, expires_at) VALUES (:serverId, :jti, :expires)
                        ON CONFLICT DO NOTHING
                        """)
                .param("serverId", serverId)
                .param("jti", jti)
                .param("expires", Sql.ts(expiresAt))
                .update() == 1;
    }

    @Scheduled(fixedDelayString = "PT5M", initialDelayString = "PT5M")
    public void purge() {
        jdbc.sql("DELETE FROM server_request_nonces WHERE expires_at < :now")
                .param("now", Sql.ts(clock.instant()))
                .update();
    }
}
