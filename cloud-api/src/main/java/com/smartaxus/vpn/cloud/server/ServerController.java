package com.smartaxus.vpn.cloud.server;

import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.auth.Access;
import com.smartaxus.vpn.cloud.auth.AdminPrincipal;
import com.smartaxus.vpn.cloud.auth.Permission;
import com.smartaxus.vpn.cloud.server.ServerService.View;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The console's view of Local Servers. The tenant is always the signed-in console user's. */
@RestController
@RequestMapping("/api/v1/servers")
class ServerController {

    private final ServerService servers;

    ServerController(ServerService servers) {
        this.servers = servers;
    }

    @Access(Permission.SERVERS_READ)
    @GetMapping
    List<View> list(@AuthenticationPrincipal AdminPrincipal admin,
            @RequestParam(required = false) ServerStatus status) {
        return servers.list(admin, status);
    }

    @Access(Permission.SERVERS_READ)
    @GetMapping("/{id}")
    View get(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return servers.get(admin, id);
    }

    @Access(Permission.SERVERS_MANAGE)
    @PostMapping("/{id}/approve")
    View approve(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return servers.approve(admin, id);
    }

    @Access(Permission.SERVERS_MANAGE)
    @PostMapping("/{id}/reject")
    View reject(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return servers.reject(admin, id);
    }

    @Access(Permission.SERVERS_MANAGE)
    @PostMapping("/{id}/revoke")
    View revoke(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return servers.revoke(admin, id);
    }
}
