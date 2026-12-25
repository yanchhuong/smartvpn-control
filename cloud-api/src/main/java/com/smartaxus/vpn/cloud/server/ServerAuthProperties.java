package com.smartaxus.vpn.cloud.server;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * How Local Servers' signed requests are checked. Defaults are in application.yml, under
 * {@code smartvpn.server-auth}.
 *
 * @param audience the name of this API that a server must put in each signed request; not the
 *        devices' audience, so a token made for one API is refused by the other
 * @param maxTokenLifetime the longest a server-signed request may be valid
 * @param clockSkew how far a server's clock may differ from Cloud's
 * @param lastSeenUpdateInterval how often at most a server's last-contact time is written
 */
@ConfigurationProperties("smartvpn.server-auth")
public record ServerAuthProperties(String audience, Duration maxTokenLifetime, Duration clockSkew,
        Duration lastSeenUpdateInterval) {
}
