package com.smartaxus.vpn.cloud.config;

import java.io.IOException;

import jakarta.servlet.http.HttpServletResponse;

import com.smartaxus.vpn.cloud.common.ApiError;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/** Writes {@link ApiError} bodies from security filters, where controller advice does not apply. */
@Component
public class JsonErrorWriter {

    private final JsonMapper json;

    public JsonErrorWriter(JsonMapper json) {
        this.json = json;
    }

    public void write(HttpServletResponse response, HttpStatus status, String error, String message)
            throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        json.writeValue(response.getOutputStream(), new ApiError(error, message));
    }

    /** 401 when no valid sign-in or device signature was sent. */
    public AuthenticationEntryPoint entryPoint() {
        return (request, response, ex) -> write(response, HttpStatus.UNAUTHORIZED, "unauthorized",
                "Sign-in required.");
    }

    /** 403 for a missing or wrong CSRF token, or a caller without the needed role. */
    public AccessDeniedHandler accessDeniedHandler() {
        return (request, response, ex) -> {
            if (ex instanceof CsrfException) {
                write(response, HttpStatus.FORBIDDEN, "csrf_invalid", "Missing or invalid CSRF token.");
            } else {
                write(response, HttpStatus.FORBIDDEN, "forbidden", "Not allowed.");
            }
        };
    }
}
