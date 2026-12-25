package com.smartaxus.vpn.local.auth;

import java.time.Clock;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.stereotype.Component;

/**
 * Starts a dashboard session after a successful sign-in: gives the session a new ID (against session
 * fixation), stores the user in it, and issues a new CSRF token.
 *
 * <p>The session also remembers when it was signed in and the user's session epoch at that moment.
 * {@link SessionGuardFilter} compares both on every request, so raising the epoch in the database
 * ends all of a user's sessions, from any process.
 */
@Component
public class SessionLogin {

    static final String SIGNED_IN_AT = "smartvpn.signedInAt";
    static final String SESSION_EPOCH = "smartvpn.sessionEpoch";

    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();
    private final SecurityContextRepository contextRepository;
    private final CsrfAuthenticationStrategy csrfRotation;
    private final Clock clock;

    public SessionLogin(SecurityContextRepository contextRepository, CsrfAuthenticationStrategy csrfRotation,
            Clock clock) {
        this.contextRepository = contextRepository;
        this.csrfRotation = csrfRotation;
        this.clock = clock;
    }

    void start(AdminAuthentication authentication, int sessionEpoch, HttpServletRequest request,
            HttpServletResponse response) {
        if (request.getSession(false) != null) {
            request.changeSessionId();
        }
        SecurityContext context = holder.createEmptyContext();
        context.setAuthentication(authentication);
        holder.setContext(context);
        contextRepository.saveContext(context, request, response);
        HttpSession session = request.getSession();
        session.setAttribute(SIGNED_IN_AT, clock.instant());
        session.setAttribute(SESSION_EPOCH, sessionEpoch);
        csrfRotation.onAuthentication(authentication, request, response);
    }
}
