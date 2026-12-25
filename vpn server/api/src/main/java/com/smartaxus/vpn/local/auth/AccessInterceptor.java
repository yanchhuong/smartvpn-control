package com.smartaxus.vpn.local.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.smartaxus.vpn.local.common.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Deny by default for the dashboard API: a request reaches a handler only if the handler declares a
 * permission with {@link Access} and the signed-in user's role has it. A handler without a
 * declaration is refused for everyone, so a new endpoint cannot be reachable by accident.
 */
@Component
public class AccessInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(AccessInterceptor.class);

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        if (!(handler instanceof HandlerMethod method)) {
            return true; // not an endpoint of ours: answered "not found" further on
        }
        Access access = method.getMethodAnnotation(Access.class);
        if (access == null) {
            log.error("Refused: {} declares no @Access permission", method.getShortLogMessage());
            throw ApiException.forbidden("forbidden", "Not allowed.");
        }
        if (access.value() == Permission.PUBLIC) {
            return true;
        }
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !(authentication.getPrincipal() instanceof AdminPrincipal admin)) {
            throw ApiException.unauthorized("unauthorized", "Sign-in required.");
        }
        if (!admin.role().allows(access.value())) {
            throw ApiException.forbidden("forbidden", "Not allowed.");
        }
        return true;
    }
}
