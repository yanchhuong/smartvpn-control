package com.smartaxus.vpn.cloud.server;

import jakarta.servlet.http.HttpServletRequest;

import com.smartaxus.vpn.cloud.common.RequestInfo;
import com.smartaxus.vpn.cloud.server.ServerRegistrationService.Registered;
import com.smartaxus.vpn.cloud.server.ServerService.Status;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The API Local Servers call (D-SVPN-024). Registration needs a server code and a proof; everything
 * else needs a server-signed token (SecurityConfig, ServerTokenVerifier).
 */
@RestController
@RequestMapping("/api/server/v1")
class ServerApiController {

    private final ServerRegistrationService registration;
    private final ServerService servers;

    ServerApiController(ServerRegistrationService registration, ServerService servers) {
        this.registration = registration;
        this.servers = servers;
    }

    /**
     * Everything a Local Server sends to register. A public key only: there is no field for a
     * private key, and a request with any other field is refused.
     */
    record RegisterRequest(String code, String serverName, String identityPublicKey, String timestamp,
            String proof) {

        @Override
        public String toString() {
            return "RegisterRequest[REDACTED]";
        }
    }

    @PostMapping("/register")
    ResponseEntity<Registered> register(@RequestBody RegisterRequest body, HttpServletRequest request) {
        Registered registered = registration.register(body.code(), body.serverName(), body.identityPublicKey(),
                body.timestamp(), body.proof(), RequestInfo.clientAddress(request));
        return ResponseEntity.status(HttpStatus.CREATED).body(registered);
    }

    /** For a pending server too: it asks here whether it has been approved. */
    @GetMapping("/status")
    Status status(@AuthenticationPrincipal ServerPrincipal server) {
        return servers.status(server);
    }
}
