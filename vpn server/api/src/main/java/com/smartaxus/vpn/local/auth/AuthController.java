package com.smartaxus.vpn.local.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.smartaxus.vpn.local.auth.AuthService.Me;
import com.smartaxus.vpn.local.auth.AuthService.MfaSetup;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Dashboard sign-in for local users (D-SVPN-023). Signing out is {@code POST /api/v1/auth/logout}, handled by the security filter
 * chain. Request records that carry a secret hide it in {@code toString}.
 */
@RestController
@RequestMapping("/api/v1/auth")
class AuthController {

    private final AuthService auth;

    AuthController(AuthService auth) {
        this.auth = auth;
    }

    record LoginRequest(String email, String password, String code) {

        @Override
        public String toString() {
            return "LoginRequest[REDACTED]";
        }
    }

    record PasswordChangeRequest(String currentPassword, String newPassword) {

        @Override
        public String toString() {
            return "PasswordChangeRequest[REDACTED]";
        }
    }

    record MfaConfirmRequest(String code) {

        @Override
        public String toString() {
            return "MfaConfirmRequest[REDACTED]";
        }
    }

    /** Sets the XSRF-TOKEN cookie, which the dashboard sends back in the X-XSRF-TOKEN header. */
    @Access(Permission.PUBLIC)
    @GetMapping("/csrf")
    ResponseEntity<Void> csrf() {
        return ResponseEntity.noContent().build();
    }

    @Access(Permission.PUBLIC)
    @PostMapping("/login")
    Me login(@RequestBody LoginRequest body, HttpServletRequest request, HttpServletResponse response) {
        return auth.login(body.email(), body.password(), body.code(), request, response);
    }

    @Access(Permission.SELF)
    @GetMapping("/me")
    Me me(@AuthenticationPrincipal AdminPrincipal admin) {
        return auth.me(admin);
    }

    @Access(Permission.SELF)
    @PostMapping("/password")
    ResponseEntity<Void> changePassword(@AuthenticationPrincipal AdminPrincipal admin,
            @RequestBody PasswordChangeRequest body, HttpServletRequest request, HttpServletResponse response) {
        auth.changePassword(admin, body.currentPassword(), body.newPassword(), request, response);
        return ResponseEntity.noContent().build();
    }

    @Access(Permission.SELF)
    @PostMapping("/mfa/setup")
    MfaSetup setupMfa(@AuthenticationPrincipal AdminPrincipal admin) {
        return auth.setupMfa(admin);
    }

    @Access(Permission.SELF)
    @PostMapping("/mfa/confirm")
    Me confirmMfa(@AuthenticationPrincipal AdminPrincipal admin, @RequestBody MfaConfirmRequest body) {
        return auth.confirmMfa(admin, body.code());
    }
}
