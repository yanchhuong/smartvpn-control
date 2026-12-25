package com.smartaxus.vpn.local.cloud;

import java.time.Clock;
import java.util.Optional;

import com.smartaxus.vpn.local.config.LocalProperties;
import org.springframework.stereotype.Component;

/**
 * The one client for Smart Axus Cloud, shared by registration and the device list. Without a Cloud
 * address the server still runs (local sign-in, the saved device list), but cannot register or fetch.
 * The address is checked here, so a wrong one stops the server at start.
 */
@Component
public class CloudConnection {

    private final CloudClient client;

    public CloudConnection(LocalProperties properties, Clock clock) {
        LocalProperties.Cloud settings = properties.cloud();
        this.client = settings == null || settings.url() == null || settings.url().isBlank() ? null
                : new CloudClient(settings.url(), settings.connectTimeout(), settings.requestTimeout(), clock);
    }

    public Optional<CloudClient> client() {
        return Optional.ofNullable(client);
    }
}
