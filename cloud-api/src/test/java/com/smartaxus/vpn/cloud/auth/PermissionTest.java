package com.smartaxus.vpn.cloud.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

import com.smartaxus.vpn.cloud.common.ApiException;
import com.smartaxus.vpn.cloud.support.IntegrationTest;
import com.smartaxus.vpn.cloud.support.TestAdmin;
import com.smartaxus.vpn.cloud.support.TestDevice;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Deny by default: every console endpoint declares the permission it needs, an endpoint that
 * declares none is refused, and a read-only user can change nothing.
 */
class PermissionTest extends IntegrationTest {

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlers;

    @Autowired
    private AccessInterceptor interceptor;

    /** The permission of every console endpoint. A new endpoint must be added here, with its permission. */
    private static final Map<String, Permission> EXPECTED = new TreeMap<>(Map.ofEntries(
            Map.entry("GET /api/v1/auth/csrf", Permission.PUBLIC),
            Map.entry("POST /api/v1/auth/login", Permission.PUBLIC),
            Map.entry("GET /api/v1/auth/me", Permission.SELF),
            Map.entry("POST /api/v1/auth/password", Permission.SELF),
            Map.entry("POST /api/v1/auth/mfa/setup", Permission.SELF),
            Map.entry("POST /api/v1/auth/mfa/confirm", Permission.SELF),
            Map.entry("GET /api/v1/devices", Permission.DEVICES_READ),
            Map.entry("GET /api/v1/devices/{id}", Permission.DEVICES_READ),
            Map.entry("POST /api/v1/devices/{id}/approve", Permission.DEVICES_MANAGE),
            Map.entry("POST /api/v1/devices/{id}/reject", Permission.DEVICES_MANAGE),
            Map.entry("POST /api/v1/devices/{id}/revoke", Permission.DEVICES_MANAGE),
            Map.entry("GET /api/v1/enrollment-codes", Permission.ENROLLMENT_CODES_READ),
            Map.entry("POST /api/v1/enrollment-codes", Permission.ENROLLMENT_CODES_MANAGE),
            Map.entry("POST /api/v1/enrollment-codes/{id}/revoke", Permission.ENROLLMENT_CODES_MANAGE),
            Map.entry("GET /api/v1/connections", Permission.CONNECTIONS_READ),
            Map.entry("POST /api/v1/connections", Permission.CONNECTIONS_MANAGE),
            Map.entry("POST /api/v1/connections/{id}/remove", Permission.CONNECTIONS_MANAGE),
            Map.entry("GET /api/v1/audit-events", Permission.AUDIT_READ),
            Map.entry("GET /api/v1/console-users", Permission.CONSOLE_USERS_READ),
            Map.entry("POST /api/v1/console-users", Permission.CONSOLE_USERS_MANAGE),
            Map.entry("POST /api/v1/console-users/{id}/role", Permission.CONSOLE_USERS_MANAGE),
            Map.entry("POST /api/v1/console-users/{id}/disable", Permission.CONSOLE_USERS_MANAGE),
            Map.entry("POST /api/v1/console-users/{id}/enable", Permission.CONSOLE_USERS_MANAGE),
            Map.entry("POST /api/v1/console-users/{id}/reset-sign-in", Permission.CONSOLE_USERS_MANAGE),
            Map.entry("GET /api/v1/servers", Permission.SERVERS_READ),
            Map.entry("GET /api/v1/servers/{id}", Permission.SERVERS_READ),
            Map.entry("POST /api/v1/servers/{id}/approve", Permission.SERVERS_MANAGE),
            Map.entry("POST /api/v1/servers/{id}/reject", Permission.SERVERS_MANAGE),
            Map.entry("POST /api/v1/servers/{id}/revoke", Permission.SERVERS_MANAGE)));

    /** D-SVPN-020: exactly what each role may do. A change to a role must be made here too. */
    private static final Map<AdminRole, Set<Permission>> ROLES = Map.of(
            AdminRole.OWNER, EnumSet.complementOf(EnumSet.of(Permission.PUBLIC)),
            AdminRole.ADMIN, EnumSet.complementOf(EnumSet.of(Permission.PUBLIC, Permission.CONSOLE_USERS_MANAGE)),
            AdminRole.AUDITOR, EnumSet.of(Permission.SELF, Permission.DEVICES_READ, Permission.ENROLLMENT_CODES_READ,
                    Permission.CONNECTIONS_READ, Permission.AUDIT_READ, Permission.CONSOLE_USERS_READ,
                    Permission.SERVERS_READ),
            AdminRole.VIEWER, EnumSet.of(Permission.SELF, Permission.DEVICES_READ, Permission.ENROLLMENT_CODES_READ,
                    Permission.CONNECTIONS_READ, Permission.SERVERS_READ));

    @Test
    void everyConsoleEndpointDeclaresItsPermission() {
        Map<String, Permission> actual = new TreeMap<>();
        handlers.getHandlerMethods().forEach((info, method) -> {
            for (String pattern : info.getPatternValues()) {
                if (!pattern.startsWith("/api/v1/")) {
                    continue;
                }
                Access access = method.getMethodAnnotation(Access.class);
                assertThat(access).as(pattern + " declares no @Access permission").isNotNull();
                assertThat(info.getMethodsCondition().getMethods()).as(pattern + " must name its HTTP method")
                        .isNotEmpty();
                for (RequestMethod m : info.getMethodsCondition().getMethods()) {
                    actual.put(m.name() + " " + pattern, access.value());
                }
            }
        });
        assertThat(actual).isEqualTo(EXPECTED);
    }

    @Test
    void eachRoleHasExactlyItsPermissions() {
        assertThat(ROLES.keySet()).containsExactlyInAnyOrder(AdminRole.values());
        for (AdminRole role : AdminRole.values()) {
            for (Permission permission : Permission.values()) {
                assertThat(role.allows(permission)).as(role + " " + permission)
                        .isEqualTo(ROLES.get(role).contains(permission));
            }
        }
    }

    @Test
    void readOnlyRolesChangeNothingAndOnlyOwnersManageConsoleUsers() {
        EXPECTED.forEach((route, permission) -> {
            boolean isChange = route.startsWith("POST ") && !route.startsWith("POST /api/v1/auth/");
            for (AdminRole readOnly : new AdminRole[] {AdminRole.VIEWER, AdminRole.AUDITOR}) {
                boolean may = permission == Permission.PUBLIC || readOnly.allows(permission);
                assertThat(may && isChange).as("a " + readOnly + " must not be able to call " + route).isFalse();
            }
            boolean usersChange = isChange && route.contains("/console-users");
            assertThat(AdminRole.ADMIN.allows(permission) && usersChange).as("ADMIN and " + route).isFalse();
            assertThat(permission == Permission.PUBLIC || AdminRole.OWNER.allows(permission)).as(route).isTrue();
        });
        assertThat(AdminRole.VIEWER.allows(Permission.AUDIT_READ)).isFalse();
        assertThat(AdminRole.VIEWER.allows(Permission.CONSOLE_USERS_READ)).isFalse();
    }

    @Test
    void anEndpointWithoutADeclarationIsRefusedForEveryone() throws Exception {
        class Undeclared {
            @SuppressWarnings("unused")
            public void handler() {
            }
        }
        HandlerMethod undeclared = new HandlerMethod(new Undeclared(), Undeclared.class.getMethod("handler"));
        assertThatThrownBy(() -> interceptor.preHandle(new MockHttpServletRequest(), new MockHttpServletResponse(),
                undeclared)).isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.status()).isEqualTo(HttpStatus.FORBIDDEN));
    }

    @Test
    void aViewerReadsButChangesNothing() throws Exception {
        TestAdmin admin = newTenant("Viewer");
        TestAdmin viewer = newUser(admin, "VIEWER");
        TestDevice pending = enrolled(admin, "viewer-pending");
        TestDevice one = approved(admin, "viewer-one");
        TestDevice two = approved(admin, "viewer-two");
        String codeId = body(admin.session().perform(postJson("/api/v1/enrollment-codes", Map.of())))
                .get("id").asString();
        String connectionId = body(admin.session().perform(postJson("/api/v1/connections", Map.of("deviceAId",
                one.deviceId.toString(), "deviceBId", two.deviceId.toString())))).get("id").asString();

        viewer.session().perform(get("/api/v1/auth/me")).andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("VIEWER"));
        viewer.session().perform(get("/api/v1/devices")).andExpect(status().isOk());
        viewer.session().perform(get("/api/v1/devices/" + pending.deviceId)).andExpect(status().isOk());
        viewer.session().perform(get("/api/v1/enrollment-codes")).andExpect(status().isOk());
        viewer.session().perform(get("/api/v1/connections")).andExpect(status().isOk());

        for (String path : new String[] {
                "/api/v1/devices/" + pending.deviceId + "/approve",
                "/api/v1/devices/" + pending.deviceId + "/reject",
                "/api/v1/devices/" + one.deviceId + "/revoke",
                "/api/v1/enrollment-codes/" + codeId + "/revoke",
                "/api/v1/connections/" + connectionId + "/remove",
                "/api/v1/devices/" + UUID.randomUUID() + "/approve"}) { // no hint whether the ID exists
            viewer.session().perform(post(path)).andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("forbidden"));
        }
        viewer.session().perform(postJson("/api/v1/enrollment-codes", Map.of())).andExpect(status().isForbidden());
        viewer.session().perform(postJson("/api/v1/connections", Map.of("deviceAId", one.deviceId.toString(),
                "deviceBId", pending.deviceId.toString()))).andExpect(status().isForbidden());
        viewer.session().perform(get("/api/v1/audit-events")).andExpect(status().isForbidden());

        // Nothing changed.
        admin.session().perform(get("/api/v1/devices/" + pending.deviceId))
                .andExpect(jsonPath("$.status").value("PENDING"));
        admin.session().perform(get("/api/v1/devices/" + one.deviceId))
                .andExpect(jsonPath("$.status").value("APPROVED"));
        // The same calls by the administrator work.
        admin.session().perform(post("/api/v1/devices/" + pending.deviceId + "/approve"))
                .andExpect(status().isOk());
    }
}
