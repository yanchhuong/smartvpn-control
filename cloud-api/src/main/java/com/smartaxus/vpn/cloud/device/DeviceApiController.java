package com.smartaxus.vpn.cloud.device;

import jakarta.servlet.http.HttpServletRequest;

import com.smartaxus.vpn.cloud.common.RequestInfo;
import com.smartaxus.vpn.cloud.device.DeviceConfigService.EndpointBody;
import com.smartaxus.vpn.cloud.device.DeviceConfigService.SignedConfig;
import com.smartaxus.vpn.cloud.device.DeviceConfigService.Status;
import com.smartaxus.vpn.cloud.device.DeviceEnrollmentService.Enrolled;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The API devices call. Enrollment needs an enrollment code and a proof; everything else needs a
 * device-signed token (SecurityConfig, DeviceTokenVerifier).
 */
@RestController
@RequestMapping("/api/device/v1")
class DeviceApiController {

    private final DeviceEnrollmentService enrollment;
    private final DeviceConfigService configs;

    DeviceApiController(DeviceEnrollmentService enrollment, DeviceConfigService configs) {
        this.enrollment = enrollment;
        this.configs = configs;
    }

    /**
     * Everything a device sends to enroll. Public keys only: there is no field for a private key,
     * and a request with any other field is refused.
     */
    record EnrollRequest(String code, String deviceName, String identityPublicKey, String wireguardPublicKey,
            String timestamp, String proof) {

        @Override
        public String toString() {
            return "EnrollRequest[REDACTED]";
        }
    }

    @PostMapping("/enroll")
    ResponseEntity<Enrolled> enroll(@RequestBody EnrollRequest body, HttpServletRequest request) {
        Enrolled enrolled = enrollment.enroll(body.code(), body.deviceName(), body.identityPublicKey(),
                body.wireguardPublicKey(), body.timestamp(), body.proof(), RequestInfo.clientAddress(request));
        return ResponseEntity.status(HttpStatus.CREATED).body(enrolled);
    }

    /** For a pending device too: it asks here whether it has been approved. */
    @GetMapping("/status")
    Status status(@AuthenticationPrincipal DevicePrincipal device) {
        return configs.status(device);
    }

    /** The key set and this device's configuration, signed by Cloud (D-SVPN-019). */
    @GetMapping("/config")
    SignedConfig config(@AuthenticationPrincipal DevicePrincipal device) {
        return configs.config(device);
    }

    /** Where other devices can reach this one ({@code IP:port}), or {@code null}: it only dials out. */
    @PutMapping("/endpoint")
    EndpointBody endpoint(@AuthenticationPrincipal DevicePrincipal device, @RequestBody EndpointBody body) {
        return configs.setEndpoint(device, body.endpoint());
    }
}
