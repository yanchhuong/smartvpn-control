package com.smartaxus.vpn.cloud.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.smartaxus.vpn.cloud.audit.AuditAction;
import com.smartaxus.vpn.cloud.audit.AuditLog;
import com.smartaxus.vpn.cloud.audit.AuditRecord;
import com.smartaxus.vpn.cloud.audit.AuditRecord.ActorType;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Component;

/** Records a sign-out in the audit log. */
@Component
public class AuditLogoutHandler implements LogoutHandler {

    private final AuditLog audit;

    public AuditLogoutHandler(AuditLog audit) {
        this.audit = audit;
    }

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        if (authentication != null && authentication.getPrincipal() instanceof AdminPrincipal user) {
            audit.record(AuditRecord.success(user.tenantId(), ActorType.ADMIN, user.userId(), AuditAction.LOGOUT,
                    "ADMIN_USER", user.userId()));
        }
    }
}
