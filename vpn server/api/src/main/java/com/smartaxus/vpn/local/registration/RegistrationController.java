package com.smartaxus.vpn.local.registration;

import com.smartaxus.vpn.local.auth.Access;
import com.smartaxus.vpn.local.auth.AdminPrincipal;
import com.smartaxus.vpn.local.auth.Permission;
import com.smartaxus.vpn.local.registration.RegistrationService.View;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** This server's registration with Smart Axus Cloud, for the dashboard's Setup page. */
@RestController
@RequestMapping("/api/v1/registration")
class RegistrationController {

    private final RegistrationService registration;

    RegistrationController(RegistrationService registration) {
        this.registration = registration;
    }

    /** The server code is used for one request to Cloud and then forgotten. */
    record RegisterRequest(String code, String serverName) {

        @Override
        public String toString() {
            return "RegisterRequest[REDACTED]";
        }
    }

    @Access(Permission.SERVER_READ)
    @GetMapping
    View view() {
        return registration.view();
    }

    @Access(Permission.SERVER_MANAGE)
    @PostMapping
    ResponseEntity<View> register(@AuthenticationPrincipal AdminPrincipal admin, @RequestBody RegisterRequest body) {
        return ResponseEntity.status(HttpStatus.CREATED).body(registration.register(admin, body.code(),
                body.serverName()));
    }

    @Access(Permission.SERVER_MANAGE)
    @PostMapping("/check")
    View check() {
        registration.check();
        return registration.view();
    }

    @Access(Permission.SERVER_MANAGE)
    @PostMapping("/reset")
    View reset(@AuthenticationPrincipal AdminPrincipal admin) {
        return registration.reset(admin);
    }
}
