package com.smartaxus.vpn.cloud.device;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

import com.smartaxus.vpn.cloud.common.Sql;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Remembers the ID of each device-signed request until that request has expired, so a captured
 * request cannot be sent again. In the database, so it holds across restarts and API instances.
 */
@Component
public class DeviceNonceStore {

    private final JdbcClient jdbc;
    private final Clock clock;

    public DeviceNonceStore(JdbcClient jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** True the first time this device uses this ID; false if it was used before. */
    public boolean remember(UUID deviceId, String jti, Instant expiresAt) {
        return jdbc.sql("""
                        INSERT INTO device_request_nonces (device_id, jti, expires_at) VALUES (:deviceId, :jti, :expires)
                        ON CONFLICT DO NOTHING
                        """)
                .param("deviceId", deviceId)
                .param("jti", jti)
                .param("expires", Sql.ts(expiresAt))
                .update() == 1;
    }

    @Scheduled(fixedDelayString = "PT5M", initialDelayString = "PT5M")
    public void purge() {
        jdbc.sql("DELETE FROM device_request_nonces WHERE expires_at < :now")
                .param("now", Sql.ts(clock.instant()))
                .update();
    }
}
