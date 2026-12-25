package com.smartaxus.vpn.cloud.auth;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import com.smartaxus.vpn.cloud.common.RequestInfo;
import com.smartaxus.vpn.cloud.common.Sql;
import com.smartaxus.vpn.cloud.config.JsonErrorWriter;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Checks every signed-in console request against the user's current row. A session is a cache of a
 * decision made at sign-in; this filter makes sure the decision still holds.
 *
 * <ul>
 * <li><b>Ended session.</b> The user is gone or disabled, their role or tenant changed, the tenant is
 * suspended, the user's session epoch moved on (password change), or the session is older than the
 * maximum age: the session is ended and the request goes on signed out, so a protected endpoint
 * answers 401.</li>
 * <li><b>Setup not finished.</b> A user who still has the temporary password, or has not set up
 * two-step sign-in, may only read who they are, finish the setup and sign out. Everything else
 * answers 403 {@code setup_required}.</li>
 * </ul>
 *
 * Not a bean: SecurityConfig adds it to the console chain only.
 */
public final class SessionGuardFilter extends OncePerRequestFilter {

    /** What a user may call before setup is finished (method and path). */
    private static final Set<String> DURING_SETUP = Set.of(
            "GET /api/v1/auth/me", "GET /api/v1/auth/csrf", "POST /api/v1/auth/login", "POST /api/v1/auth/logout",
            "POST /api/v1/auth/password", "POST /api/v1/auth/mfa/setup", "POST /api/v1/auth/mfa/confirm");

    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();
    private final JdbcClient jdbc;
    private final Clock clock;
    private final Duration sessionMaxAge;
    private final JsonErrorWriter errors;

    public SessionGuardFilter(JdbcClient jdbc, Clock clock, Duration sessionMaxAge, JsonErrorWriter errors) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.sessionMaxAge = sessionMaxAge;
        this.errors = errors;
    }

    private record UserState(UUID tenantId, boolean enabled, AdminRole role, int sessionEpoch,
            boolean mustChangePassword, boolean mfaEnabled, boolean tenantActive) {
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication authentication = holder.getContext().getAuthentication();
        if (authentication == null || !(authentication.getPrincipal() instanceof AdminPrincipal user)) {
            chain.doFilter(request, response);
            return;
        }
        HttpSession session = request.getSession(false);
        Instant signedInAt = session != null && session.getAttribute(SessionLogin.SIGNED_IN_AT) instanceof Instant i
                ? i : null;
        Integer epoch = session != null && session.getAttribute(SessionLogin.SESSION_EPOCH) instanceof Integer e
                ? e : null;
        UserState state = state(user.userId());
        if (state == null || !state.enabled() || !state.tenantActive() || state.role() != user.role()
                || !state.tenantId().equals(user.tenantId()) || epoch == null || epoch != state.sessionEpoch()
                || signedInAt == null || clock.instant().isAfter(signedInAt.plus(sessionMaxAge))) {
            if (session != null) {
                session.invalidate();
            }
            holder.clearContext();
            chain.doFilter(request, response);
            return;
        }
        if ((state.mustChangePassword() || !state.mfaEnabled())
                && !DURING_SETUP.contains(request.getMethod() + " " + RequestInfo.path(request))) {
            errors.write(response, HttpStatus.FORBIDDEN, "setup_required", state.mustChangePassword()
                    ? "Change your temporary password first, then set up two-step sign-in."
                    : "Set up two-step sign-in first.");
            return;
        }
        chain.doFilter(request, response);
    }

    private UserState state(UUID userId) {
        List<UserState> rows = jdbc.sql("""
                        SELECT u.tenant_id, u.enabled, u.role, u.session_epoch, u.must_change_password,
                               u.mfa_confirmed_at IS NOT NULL AS mfa, t.status = 'ACTIVE' AS tenant_active
                        FROM admin_users u JOIN tenants t ON t.id = u.tenant_id
                        WHERE u.id = :id
                        """)
                .param("id", userId)
                .query((rs, n) -> new UserState(Sql.uuid(rs, "tenant_id"), rs.getBoolean("enabled"),
                        AdminRole.valueOf(rs.getString("role")), rs.getInt("session_epoch"),
                        rs.getBoolean("must_change_password"), rs.getBoolean("mfa"),
                        rs.getBoolean("tenant_active")))
                .list();
        return rows.isEmpty() ? null : rows.get(0);
    }
}
