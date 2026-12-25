package com.smartaxus.vpn.local.devicelist;

import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.local.auth.Access;
import com.smartaxus.vpn.local.auth.Permission;
import com.smartaxus.vpn.local.devicelist.DeviceListService.ConnectionView;
import com.smartaxus.vpn.local.devicelist.DeviceListService.DeviceView;
import com.smartaxus.vpn.local.devicelist.DeviceListService.View;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The company's device list as Cloud sent it (slice 2.2), for the dashboard. Read-only, except "check now". */
@RestController
class DeviceListController {

    private final DeviceListService deviceList;

    DeviceListController(DeviceListService deviceList) {
        this.deviceList = deviceList;
    }

    @Access(Permission.DEVICES_READ)
    @GetMapping("/api/v1/device-list")
    View state() {
        return deviceList.view();
    }

    /** Asks Cloud now instead of waiting for the next minute. */
    @Access(Permission.SERVER_MANAGE)
    @PostMapping("/api/v1/device-list/check")
    View check() {
        return deviceList.refresh();
    }

    @Access(Permission.DEVICES_READ)
    @GetMapping("/api/v1/devices")
    List<DeviceView> devices(@RequestParam(required = false) Integer limit,
            @RequestParam(required = false) UUID after) {
        return deviceList.devices(limit, after);
    }

    @Access(Permission.DEVICES_READ)
    @GetMapping("/api/v1/connections")
    List<ConnectionView> connections(@RequestParam(required = false) Integer limit,
            @RequestParam(required = false) UUID after) {
        return deviceList.connections(limit, after);
    }
}
