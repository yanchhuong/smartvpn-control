package com.smartaxus.vpn.cloud.auth;

import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.auth.ConsoleUserService.View;
import com.smartaxus.vpn.cloud.auth.ConsoleUserService.WithPassword;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The tenant's console users (D-SVPN-020). Owners manage them; administrators and auditors may read
 * the list, so the audit log can name who did what. The tenant is always the signed-in user's.
 */
@RestController
@RequestMapping("/api/v1/console-users")
class ConsoleUserController {

    private final ConsoleUserService users;

    ConsoleUserController(ConsoleUserService users) {
        this.users = users;
    }

    record CreateRequest(String email, String role) {
    }

    record RoleRequest(String role) {
    }

    @Access(Permission.CONSOLE_USERS_READ)
    @GetMapping
    List<View> list(@AuthenticationPrincipal AdminPrincipal admin) {
        return users.list(admin);
    }

    @Access(Permission.CONSOLE_USERS_MANAGE)
    @PostMapping
    ResponseEntity<WithPassword> create(@AuthenticationPrincipal AdminPrincipal admin,
            @RequestBody CreateRequest body) {
        return ResponseEntity.status(HttpStatus.CREATED).body(users.create(admin, body.email(), body.role()));
    }

    @Access(Permission.CONSOLE_USERS_MANAGE)
    @PostMapping("/{id}/role")
    View changeRole(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id,
            @RequestBody RoleRequest body) {
        return users.changeRole(admin, id, body.role());
    }

    @Access(Permission.CONSOLE_USERS_MANAGE)
    @PostMapping("/{id}/disable")
    View disable(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return users.disable(admin, id);
    }

    @Access(Permission.CONSOLE_USERS_MANAGE)
    @PostMapping("/{id}/enable")
    View enable(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return users.enable(admin, id);
    }

    @Access(Permission.CONSOLE_USERS_MANAGE)
    @PostMapping("/{id}/reset-sign-in")
    WithPassword resetSignIn(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return users.resetSignIn(admin, id);
    }
}
