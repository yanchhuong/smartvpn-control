package com.smartaxus.vpn.cloud.server;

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
 * Reads the server token from the Authorization header and checks it for this request. Not a bean:
 * SecurityConfig adds it to the server chain only.
 */
public final class ServerTokenAuthenticationFilter extends OncePerRequestFilter {

    public static final String REGISTER_PATH = "/api/server/v1/register";
    private static final String BEARER = "Bearer ";

    private final ServerTokenVerifier verifier;
    private final JsonErrorWriter errors;
    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();

    public ServerTokenAuthenticationFilter(ServerTokenVerifier verifier, JsonErrorWriter errors) {
        this.verifier = verifier;
        this.errors = errors;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Registration is authenticated by the server code and the proof, not by a server token.
        return "POST".equals(request.getMethod()) && REGISTER_PATH.equals(request.getRequestURI());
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
            errors.write(response, HttpStatus.UNAUTHORIZED, ServerAuthException.INVALID_TOKEN,
                    "Use a Bearer server token.");
            return;
        }
        ServerPrincipal principal;
        try {
            principal = verifier.verify(header.substring(BEARER.length()).strip(), request.getMethod(),
                    request.getRequestURI());
        } catch (ServerAuthException e) {
            errors.write(response, HttpStatus.UNAUTHORIZED, e.error(), e.getMessage());
            return;
        }
        SecurityContext context = holder.createEmptyContext();
        context.setAuthentication(new ServerAuthentication(principal));
        holder.setContext(context);
        chain.doFilter(request, response);
    }
}
