package com.smartaxus.vpn.cloud.common;

import java.util.Map;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * The body of every error response.
 *
 * @param error a stable code for programs, such as {@code not_found}
 * @param message a sentence for people; never contains a secret or another tenant's data
 * @param fields for {@code validation_failed}: the fields that were wrong
 */
public record ApiError(String error, String message,
        @JsonInclude(JsonInclude.Include.NON_NULL) Map<String, String> fields) {

    public ApiError(String error, String message) {
        this(error, message, null);
    }
}
