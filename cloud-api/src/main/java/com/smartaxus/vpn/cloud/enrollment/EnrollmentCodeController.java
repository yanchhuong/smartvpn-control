package com.smartaxus.vpn.cloud.enrollment;

import java.util.List;
import java.util.UUID;

import com.smartaxus.vpn.cloud.auth.Access;
import com.smartaxus.vpn.cloud.auth.AdminPrincipal;
import com.smartaxus.vpn.cloud.auth.Permission;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeService.Created;
import com.smartaxus.vpn.cloud.enrollment.EnrollmentCodeService.View;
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
@RequestMapping("/api/v1/enrollment-codes")
class EnrollmentCodeController {

    private final EnrollmentCodeService codes;

    EnrollmentCodeController(EnrollmentCodeService codes) {
        this.codes = codes;
    }

    /** {@code kind} is DEVICE when left out, so the console's older requests keep their meaning. */
    record CreateRequest(String label, EnrollmentCodeKind kind) {
    }

    @Access(Permission.ENROLLMENT_CODES_MANAGE)
    @PostMapping
    ResponseEntity<Created> create(@AuthenticationPrincipal AdminPrincipal admin,
            @RequestBody(required = false) CreateRequest body) {
        return ResponseEntity.status(HttpStatus.CREATED).body(codes.create(admin, body == null ? null : body.label(),
                body == null ? null : body.kind()));
    }

    @Access(Permission.ENROLLMENT_CODES_READ)
    @GetMapping
    List<View> list(@AuthenticationPrincipal AdminPrincipal admin) {
        return codes.list(admin);
    }

    @Access(Permission.ENROLLMENT_CODES_MANAGE)
    @PostMapping("/{id}/revoke")
    ResponseEntity<Void> revoke(@AuthenticationPrincipal AdminPrincipal admin, @PathVariable UUID id) {
        codes.revoke(admin, id);
        return ResponseEntity.noContent().build();
    }
}
