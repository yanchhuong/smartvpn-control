package com.smartaxus.vpn.cloud.device;

import java.util.UUID;

/**
 * The device that signed the current request. {@code tenantId} and {@code status} come from the
 * device's row, read for this request: a device has no session.
 */
public record DevicePrincipal(UUID deviceId, UUID tenantId, DeviceStatus status) {
}
