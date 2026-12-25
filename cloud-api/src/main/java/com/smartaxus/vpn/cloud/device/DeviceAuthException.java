package com.smartaxus.vpn.cloud.device;

/** A device-signed request was refused. Always answered with 401 and one of these error codes. */
public class DeviceAuthException extends Exception {

    private static final long serialVersionUID = 1L;

    public static final String INVALID_TOKEN = "invalid_token";
    public static final String TOKEN_EXPIRED = "token_expired";
    public static final String TOKEN_REPLAYED = "token_replayed";
    public static final String DEVICE_REVOKED = "device_revoked";
    public static final String DEVICE_REJECTED = "device_rejected";
    public static final String TENANT_SUSPENDED = "tenant_suspended";

    private final String error;

    public DeviceAuthException(String error, String message) {
        super(message, null, false, false);
        this.error = error;
    }

    /** One answer for every malformed, unknown-key or wrongly signed token. */
    public static DeviceAuthException invalid() {
        return new DeviceAuthException(INVALID_TOKEN, "The device token is not valid.");
    }

    public String error() {
        return error;
    }
}
