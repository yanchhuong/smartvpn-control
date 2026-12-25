package com.smartaxus.vpn.cloud.auth;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.common.RequestInfo;
import com.smartaxus.vpn.cloud.config.CloudProperties;
import com.smartaxus.vpn.cloud.ratelimit.RateLimiter;
import com.smartaxus.vpn.cloud.ratelimit.RateLimiter.Bucket;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Sign-in for a tenant's console users (D-SVPN-015): a hashed password, then a required one-time
 * code. Failed attempts are counted per email and per address, and audited.
 */
@Service
public class AuthService {

    static final int MIN_PASSWORD_LENGTH = 12;
    /** bcrypt reads at most 72 bytes; a longer password is refused instead of being cut short. */
    static final int MAX_PASSWORD_BYTES = 72;
    private static final String ISSUER = "Smart VPN";

    private final AdminUsers users;
    private final PasswordEncoder encoder;
    private final MfaSecrets mfa;
    private final SessionLogin sessions;
    private final RateLimiter limiter;
    private final AuditLog audit;
    private final Clock clock;
    private final CloudProperties.RateLimits limits;
    private final TransactionTemplate tx;
    /** Checked when no user matches, so an unknown email takes as long as a wrong password. */
    private final String dummyHash;

    public AuthService(AdminUsers users, PasswordEncoder encoder, MfaSecrets mfa, SessionLogin sessions,
            RateLimiter limiter, AuditLog audit, Clock clock, CloudProperties properties,
            PlatformTransactionManager transactions) {
        this.users = users;
        this.encoder = encoder;
        this.mfa = mfa;
        this.sessions = sessions;
        this.limiter = limiter;
        this.audit = audit;
        this.clock = clock;
        this.limits = properties.rateLimits();
        this.tx = new TransactionTemplate(transactions);
        this.dummyHash = encoder.encode(UUID.randomUUID().toString());
    }

    /** Who is signed in, and what they still have to set up before they can use the console. */
    public record Me(UUID id, UUID tenantId, String email, AdminRole role, boolean mfaEnabled,
            boolean mustChangePassword, List<String> setupRequired) {
    }

    /** A new one-time-code secret, shown once so the user can add it to an authenticator app. */
    public record MfaSetup(String secret, String otpauthUri) {

        @Override
        public String toString() {
            return "MfaSetup[REDACTED]";
        }
    }

    public Me login(String emailInput, String password, String code, HttpServletRequest request,
            HttpServletResponse response) {
        if (emailInput == null || password == null) {
            throw ApiException.badRequest("bad_request", "Email and password are required.");
        }
        String email = emailInput.strip().toLowerCase(Locale.ROOT);
        Bucket byEmail = RateLimiter.bucket("login-email", email, limits.loginFailuresPerEmail());
        Bucket byAddress = RateLimiter.addressBucket("login-address", RequestInfo.clientAddress(request),
                limits.loginFailuresPerAddress());
        // The address first: an address that is over its limit must not use up an email's attempts.
        limiter.attempt(byAddress);
        limiter.attempt(byEmail);

        Optional<AdminUser> found = email.length() <= 254 ? users.findByEmail(email) : Optional.empty();
        boolean passwordOk = passwordMatches(password, found.map(AdminUser::passwordHash).orElse(null));
        if (found.isEmpty() || !passwordOk || !found.get().enabled() || !found.get().tenantActive()) {
            String reason = found.isEmpty() ? "unknown_user" : !passwordOk ? "bad_password"
                    : !found.get().enabled() ? "user_disabled" : "tenant_suspended";
            loginFailed(found.orElse(null), reason);
            // One answer for all of these, so the response does not say which emails exist.
            throw ApiException.unauthorized("invalid_credentials", "The email or password is not correct.");
        }
        AdminUser user = found.get();
        if (user.mfaEnabled()) {
            if (code == null || code.isBlank()) {
                // The first half of a normal two-step sign-in, not a failed attempt.
                limiter.succeeded(byEmail);
                limiter.succeeded(byAddress);
                throw ApiException.unauthorized("mfa_required", "Enter the code from your authenticator app.");
            }
            byte[] secret = mfa.decrypt(user.id(), user.mfaSecret());
            boolean accepted = Totp.match(secret, code.strip(), clock.instant(), user.mfaLastStep())
                    instanceof Totp.Match.Accepted a && users.recordMfaStep(user.id(), a.step());
            if (!accepted) {
                loginFailed(user, "bad_mfa_code");
                throw ApiException.unauthorized("invalid_mfa_code", "The code is not correct or was already used.");
            }
        }
        limiter.succeeded(byEmail);
        limiter.succeeded(byAddress);
        sessions.start(new AdminAuthentication(user.principal()), user.sessionEpoch(), request, response);
        audit.record(AuditRecord.success(user.tenantId(), ActorType.ADMIN, user.id(), AuditAction.LOGIN,
                "ADMIN_USER", user.id()));
        return me(user);
    }

    public Me me(AdminPrincipal principal) {
        return me(current(principal));
    }

    public void changePassword(AdminPrincipal principal, String currentPassword, String newPassword,
            HttpServletRequest request, HttpServletResponse response) {
        if (currentPassword == null || newPassword == null) {
            throw ApiException.badRequest("bad_request", "The current and the new password are required.");
        }
        AdminUser user = current(principal);
        Bucket byEmail = RateLimiter.bucket("login-email", user.email(), limits.loginFailuresPerEmail());
        limiter.attempt(byEmail);
        if (!passwordMatches(currentPassword, user.passwordHash())) {
            audit.recordIndependently(AuditRecord.failure(user.tenantId(), ActorType.ADMIN, user.id(),
                    AuditAction.PASSWORD_CHANGED, "ADMIN_USER", user.id(), "bad_password"));
            throw ApiException.forbidden("invalid_current_password", "The current password is not correct.");
        }
        limiter.succeeded(byEmail);
        if (newPassword.length() < MIN_PASSWORD_LENGTH) {
            throw ApiException.badRequest("weak_password",
                    "The new password must have at least " + MIN_PASSWORD_LENGTH + " characters.");
        }
        if (newPassword.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES) {
            throw ApiException.badRequest("weak_password", "The new password is too long.");
        }
        if (newPassword.equals(currentPassword)) {
            throw ApiException.badRequest("weak_password", "The new password must differ from the current one.");
        }
        String hash = encoder.encode(newPassword);
        int epoch = tx.execute(status -> {
            int next = users.changePassword(user.id(), hash);
            audit.record(AuditRecord.success(user.tenantId(), ActorType.ADMIN, user.id(),
                    AuditAction.PASSWORD_CHANGED, "ADMIN_USER", user.id()));
            return next;
        });
        // Every other session of this user has just ended; this one continues under the new epoch.
        sessions.start(new AdminAuthentication(user.principal()), epoch, request, response);
    }

    public MfaSetup setupMfa(AdminPrincipal principal) {
        AdminUser user = current(principal);
        if (user.mustChangePassword()) {
            throw ApiException.conflict("password_change_required", "Change your temporary password first.");
        }
        byte[] secret = mfa.newSecret();
        if (user.mfaEnabled() || !users.storePendingMfa(user.id(), mfa.encrypt(user.id(), secret))) {
            throw ApiException.conflict("mfa_already_set_up", "Two-step sign-in is already set up.");
        }
        String base32 = Base32.encode(secret);
        String issuer = URLEncoder.encode(ISSUER, StandardCharsets.UTF_8).replace("+", "%20");
        String account = URLEncoder.encode(user.email(), StandardCharsets.UTF_8).replace("+", "%20");
        String uri = "otpauth://totp/" + issuer + ":" + account + "?secret=" + base32 + "&issuer=" + issuer
                + "&algorithm=SHA1&digits=" + Totp.DIGITS + "&period=" + Totp.STEP_SECONDS;
        return new MfaSetup(base32, uri);
    }

    public Me confirmMfa(AdminPrincipal principal, String code) {
        AdminUser user = current(principal);
        if (user.mfaEnabled()) {
            throw ApiException.conflict("mfa_already_set_up", "Two-step sign-in is already set up.");
        }
        if (user.mfaSecret() == null) {
            throw ApiException.conflict("mfa_setup_not_started", "Start the two-step sign-in setup first.");
        }
        byte[] secret = mfa.decrypt(user.id(), user.mfaSecret());
        if (!(Totp.match(secret, code == null ? "" : code.strip(), clock.instant(), null)
                instanceof Totp.Match.Accepted accepted)) {
            throw ApiException.badRequest("invalid_mfa_code", "The code is not correct.");
        }
        tx.executeWithoutResult(status -> {
            if (!users.confirmMfa(user.id(), accepted.step(), clock.instant())) {
                throw ApiException.conflict("mfa_already_set_up", "Two-step sign-in is already set up.");
            }
            audit.record(AuditRecord.success(user.tenantId(), ActorType.ADMIN, user.id(), AuditAction.MFA_ENABLED,
                    "ADMIN_USER", user.id()));
        });
        return me(current(principal));
    }

    private AdminUser current(AdminPrincipal principal) {
        return users.findById(principal.userId())
                .filter(u -> u.tenantId().equals(principal.tenantId()))
                .orElseThrow(() -> ApiException.unauthorized("unauthorized", "Sign-in required."));
    }

    /** The attempt stays counted against the email and the address (see RateLimiter#attempt). */
    private void loginFailed(AdminUser user, String reason) {
        // The email that was typed is not recorded: people type passwords into the wrong field.
        audit.recordIndependently(user == null
                ? AuditRecord.failure(null, ActorType.ANONYMOUS, null, AuditAction.LOGIN, null, null, reason)
                : AuditRecord.failure(user.tenantId(), ActorType.ADMIN, user.id(), AuditAction.LOGIN, "ADMIN_USER",
                        user.id(), reason));
    }

    private boolean passwordMatches(String raw, String hash) {
        boolean tooLong = raw.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES;
        boolean matches = encoder.matches(tooLong ? "" : raw, hash == null ? dummyHash : hash);
        return matches && hash != null && !tooLong;
    }

    private static Me me(AdminUser user) {
        List<String> setup = new ArrayList<>();
        if (user.mustChangePassword()) {
            setup.add("password");
        }
        if (!user.mfaEnabled()) {
            setup.add("mfa");
        }
        return new Me(user.id(), user.tenantId(), user.email(), user.role(), user.mfaEnabled(),
                user.mustChangePassword(), List.copyOf(setup));
    }
}
