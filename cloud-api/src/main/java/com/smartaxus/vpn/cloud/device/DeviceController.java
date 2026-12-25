package com.smartaxus.vpn.cloud.device;

import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.auth.Access;
import com.smartaxus.vpn.cloud.auth.AdminPrincipal;
import com.smartaxus.vpn.cloud.auth.Permission;
import com.smartaxus.vpn.cloud.device.DeviceService.View;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The console's view of devices. The tenant is always the signed-in administrator's. */
@RestController
@RequestMapping("/api/v1/devices")
class DeviceController {

    private final DeviceService devices;

    DeviceController(DeviceService devices) {
        this.devices = devices;
    }

    @Access(Permission.DEVICES_READ)
    @GetMapping
    List<View> list(@AuthenticationPrincipal AdminPrincipal admin,
            @RequestParam(required = false) DeviceStatus status) {
        return devices.list(admin, status);
    }

    @Access(Permission.DEVICES_READ)
    @GetMapping("/{id}")
    View get(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return devices.get(admin, id);
    }

    @Access(Permission.DEVICES_MANAGE)
    @PostMapping("/{id}/approve")
    View approve(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return devices.approve(admin, id);
    }

    @Access(Permission.DEVICES_MANAGE)
    @PostMapping("/{id}/reject")
    View reject(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return devices.reject(admin, id);
    }

    @Access(Permission.DEVICES_MANAGE)
    @PostMapping("/{id}/revoke")
    View revoke(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        return devices.revoke(admin, id);
    }
}
