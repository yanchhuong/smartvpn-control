package com.smartaxus.vpn.cloud.snapshot;

import java.util.regex.Pattern;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.server.ServerPrincipal;
import com.smartaxus.vpn.cloud.snapshot.SnapshotService.Answer;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The device list for Local Servers (Phase 2 slice 2.2). Every call needs a token the server signed for
 * exactly this method and path, so the version and page, being in the path, are signed too. The
 * tenant and the server come only from the token.
 */
@RestController
@RequestMapping("/api/server/v1/snapshot")
class SnapshotController {

    private static final Pattern VERSION = Pattern.compile("[1-9][0-9]{0,18}");
    private static final Pattern PAGE = Pattern.compile("[1-9][0-9]{0,5}");

    private final SnapshotService snapshots;

    SnapshotController(SnapshotService snapshots) {
        this.snapshots = snapshots;
    }

    /** Page 1 of the current version. */
    @GetMapping
    Answer current(@AuthenticationPrincipal ServerPrincipal server) {
        return snapshots.current(server);
    }

    /** "Still current" if {@code version} is the current one, otherwise page 1 of the current version. */
    @GetMapping("/since/{version}")
    Answer since(@AuthenticationPrincipal ServerPrincipal server, @PathVariable String version) {
        return snapshots.since(server, version(version));
    }

    /** One page of a version Cloud still keeps. */
    @GetMapping("/{version}/pages/{page}")
    Answer page(@AuthenticationPrincipal ServerPrincipal server, @PathVariable String version,
            @PathVariable String page) {
        if (!PAGE.matcher(page).matches()) {
            throw badRequest();
        }
        return snapshots.page(server, version(version), Integer.parseInt(page));
    }

    private static long version(String text) {
        if (!VERSION.matcher(text).matches()) {
            throw badRequest();
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            throw badRequest();
        }
    }

    private static ApiException badRequest() {
        return ApiException.badRequest("bad_request", "The version and the page are positive whole numbers.");
    }
}
