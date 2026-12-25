package com.smartaxus.vpn.cloud.common;

import org.springframework.http.HttpStatus;

/** A refusal with an HTTP status and a stable error code. The message is shown to the caller. */
public class ApiException extends RuntimeException {

    private final HttpStatus status;
    private final String error;

    public ApiException(HttpStatus status, String error, String message) {
        super(message);
        this.status = status;
        this.error = error;
    }

    public HttpStatus status() {
        return status;
    }

    public String error() {
        return error;
    }

    public static ApiException badRequest(String error, String message) {
        return new ApiException(HttpStatus.BAD_REQUEST, error, message);
    }

    /**
     * The same answer whether the thing does not exist or belongs to another tenant, so nothing about
     * another tenant is revealed.
     */
    public static ApiException notFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "not_found", "Not found.");
    }

    public static ApiException conflict(String error, String message) {
        return new ApiException(HttpStatus.CONFLICT, error, message);
    }

    public static ApiException unauthorized(String error, String message) {
        return new ApiException(HttpStatus.UNAUTHORIZED, error, message);
    }

    public static ApiException forbidden(String error, String message) {
        return new ApiException(HttpStatus.FORBIDDEN, error, message);
    }
}
