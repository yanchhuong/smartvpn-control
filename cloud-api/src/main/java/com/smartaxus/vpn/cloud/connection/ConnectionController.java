package com.smartaxus.vpn.cloud.connection;

import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.auth.Access;
import com.smartaxus.vpn.cloud.auth.AdminPrincipal;
import com.smartaxus.vpn.cloud.auth.Permission;
import com.smartaxus.vpn.cloud.connection.ConnectionService.View;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/connections")
class ConnectionController {

    private final ConnectionService connections;

    ConnectionController(ConnectionService connections) {
        this.connections = connections;
    }

    record CreateRequest(UUID deviceAId, UUID deviceBId) {
    }

    @Access(Permission.CONNECTIONS_MANAGE)
    @PostMapping
    ResponseEntity<View> create(@AuthenticationPrincipal AdminPrincipal admin, @RequestBody CreateRequest body) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(connections.create(admin, body.deviceAId(), body.deviceBId()));
    }

    @Access(Permission.CONNECTIONS_READ)
    @GetMapping
    List<View> list(@AuthenticationPrincipal AdminPrincipal admin) {
        return connections.list(admin);
    }

    @Access(Permission.CONNECTIONS_MANAGE)
    @PostMapping("/{id}/remove")
    View remove(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return connections.remove(admin, id);
    }
}
