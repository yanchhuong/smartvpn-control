package com.smartaxus.vpn.cloud.device;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.smartaxus.vpn.cloud.config.JsonErrorWriter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Reads the device token from the Authorization header and checks it for this request. Not a bean:
 * SecurityConfig adds it to the device chain only.
 */
public final class DeviceTokenAuthenticationFilter extends OncePerRequestFilter {

    public static final String ENROLL_PATH = "/api/device/v1/enroll";
    private static final String BEARER = "Bearer ";

    private final DeviceTokenVerifier verifier;
    private final JsonErrorWriter errors;
    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();

    public DeviceTokenAuthenticationFilter(DeviceTokenVerifier verifier, JsonErrorWriter errors) {
        this.verifier = verifier;
        this.errors = errors;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Enrollment is authenticated by the enrollment code and the proof, not by a device token.
        return "POST".equals(request.getMethod()) && ENROLL_PATH.equals(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null) {
            chain.doFilter(request, response);
            return;
        }
        if (!header.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            errors.write(response, HttpStatus.UNAUTHORIZED, DeviceAuthException.INVALID_TOKEN,
                    "Use a Bearer device token.");
            return;
        }
        DevicePrincipal principal;
        try {
            principal = verifier.verify(header.substring(BEARER.length()).strip(), request.getMethod(),
                    request.getRequestURI());
        } catch (DeviceAuthException e) {
            errors.write(response, HttpStatus.UNAUTHORIZED, e.error(), e.getMessage());
            return;
        }
        SecurityContext context = holder.createEmptyContext();
        context.setAuthentication(new DeviceAuthentication(principal));
        holder.setContext(context);
        chain.doFilter(request, response);
    }
}
