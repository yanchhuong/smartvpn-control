package com.smartaxus.vpn.local.auth;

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

import com.smartaxus.vpn.local.common.ApiException;
import com.smartaxus.vpn.local.support.IntegrationTest;
import com.smartaxus.vpn.local.support.TestAdmin;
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
 * Deny by default: every dashboard endpoint declares the permission it needs, an endpoint that
 * declares none is refused, each role has exactly the permissions of the Local Server's matrix, and a
 * read-only user can change nothing.
 */
class PermissionTest extends IntegrationTest {

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlers;

    @Autowired
    private AccessInterceptor interceptor;

    /** The permission of every dashboard endpoint. A new endpoint must be added here, with its permission. */
    private static final Map<String, Permission> EXPECTED = new TreeMap<>(Map.ofEntries(
            Map.entry("GET /api/v1/auth/csrf", Permission.PUBLIC),
            Map.entry("POST /api/v1/auth/login", Permission.PUBLIC),
            Map.entry("GET /api/v1/auth/me", Permission.SELF),
            Map.entry("POST /api/v1/auth/password", Permission.SELF),
            Map.entry("POST /api/v1/auth/mfa/setup", Permission.SELF),
            Map.entry("POST /api/v1/auth/mfa/confirm", Permission.SELF),
            Map.entry("GET /api/v1/audit-events", Permission.AUDIT_READ),
            Map.entry("GET /api/v1/local-users", Permission.LOCAL_USERS_READ),
            Map.entry("POST /api/v1/local-users", Permission.LOCAL_USERS_MANAGE),
            Map.entry("POST /api/v1/local-users/{id}/role", Permission.LOCAL_USERS_MANAGE),
            Map.entry("POST /api/v1/local-users/{id}/disable", Permission.LOCAL_USERS_MANAGE),
            Map.entry("POST /api/v1/local-users/{id}/enable", Permission.LOCAL_USERS_MANAGE),
            Map.entry("POST /api/v1/local-users/{id}/reset-sign-in", Permission.LOCAL_USERS_MANAGE),
            Map.entry("GET /api/v1/registration", Permission.SERVER_READ),
            Map.entry("POST /api/v1/registration", Permission.SERVER_MANAGE),
            Map.entry("POST /api/v1/registration/check", Permission.SERVER_MANAGE),
            Map.entry("POST /api/v1/registration/reset", Permission.SERVER_MANAGE)));

    /**
     * D-SVPN-023 with the role names of D-SVPN-020: exactly what each role may do on the Local Server.
     * A change to a role must be made here too.
     */
    private static final Map<AdminRole, Set<Permission>> ROLES = Map.of(
            AdminRole.OWNER, EnumSet.complementOf(EnumSet.of(Permission.PUBLIC)),
            AdminRole.ADMIN, EnumSet.complementOf(EnumSet.of(Permission.PUBLIC, Permission.LOCAL_USERS_MANAGE)),
            AdminRole.AUDITOR, EnumSet.of(Permission.SELF, Permission.SERVER_READ, Permission.DEVICES_READ,
                    Permission.AUDIT_READ, Permission.LOCAL_USERS_READ),
            AdminRole.VIEWER, EnumSet.of(Permission.SELF, Permission.SERVER_READ, Permission.DEVICES_READ));

    @Test
    void everyDashboardEndpointDeclaresItsPermission() {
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
        // The matrix row by row, as the requirement states it.
        assertThat(AdminRole.ADMIN.allows(Permission.SERVER_MANAGE)).isTrue();
        assertThat(AdminRole.AUDITOR.allows(Permission.SERVER_MANAGE)).isFalse();
        assertThat(AdminRole.VIEWER.allows(Permission.SERVER_MANAGE)).isFalse();
        assertThat(AdminRole.VIEWER.allows(Permission.AUDIT_READ)).isFalse();
        assertThat(AdminRole.VIEWER.allows(Permission.LOCAL_USERS_READ)).isFalse();
        assertThat(AdminRole.ADMIN.allows(Permission.LOCAL_USERS_MANAGE)).isFalse();
        for (AdminRole role : AdminRole.values()) {
            assertThat(role.allows(Permission.SELF)).as(role + " SELF").isTrue();
            assertThat(role.allows(Permission.SERVER_READ)).as(role + " SERVER_READ").isTrue();
            assertThat(role.allows(Permission.DEVICES_READ)).as(role + " DEVICES_READ").isTrue();
        }
    }

    @Test
    void readOnlyRolesChangeNothingAndOnlyOwnersManageLocalUsers() {
        EXPECTED.forEach((route, permission) -> {
            boolean isChange = route.startsWith("POST ") && !route.startsWith("POST /api/v1/auth/");
            for (AdminRole readOnly : new AdminRole[] {AdminRole.VIEWER, AdminRole.AUDITOR}) {
                boolean may = permission == Permission.PUBLIC || readOnly.allows(permission);
                assertThat(may && isChange).as("a " + readOnly + " must not be able to call " + route).isFalse();
            }
            boolean usersChange = isChange && route.contains("/local-users");
            assertThat(AdminRole.ADMIN.allows(permission) && usersChange).as("ADMIN and " + route).isFalse();
            assertThat(permission == Permission.PUBLIC || AdminRole.OWNER.allows(permission)).as(route).isTrue();
        });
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
    void aViewerReadsOnlyWhatItMayAndChangesNothing() throws Exception {
        TestAdmin ownerUser = newOwner();
        TestAdmin viewer = newUser("VIEWER");
        TestAdmin target = newUser("ADMIN");

        viewer.session().perform(get("/api/v1/auth/me")).andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("VIEWER"));
        viewer.session().perform(get("/api/v1/audit-events")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("forbidden"));
        viewer.session().perform(get("/api/v1/local-users")).andExpect(status().isForbidden());

        for (String path : new String[] {
                "/api/v1/local-users/" + target.userId() + "/disable",
                "/api/v1/local-users/" + target.userId() + "/enable",
                "/api/v1/local-users/" + target.userId() + "/reset-sign-in",
                "/api/v1/local-users/" + UUID.randomUUID() + "/disable"}) { // no hint whether the ID exists
            viewer.session().perform(post(path)).andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("forbidden"));
        }
        viewer.session().perform(postJson("/api/v1/local-users/" + target.userId() + "/role",
                Map.of("role", "VIEWER"))).andExpect(status().isForbidden());
        viewer.session().perform(postJson("/api/v1/local-users", Map.of("email", uniqueEmail("x"), "role",
                "OWNER"))).andExpect(status().isForbidden());

        // Nothing changed, and the same call by the owner works.
        assertThat(owner.sql("SELECT role || ' ' || enabled FROM admin_users WHERE id = :id")
                .param("id", target.userId()).query(String.class).single()).isEqualTo("ADMIN true");
        ownerUser.session().perform(post("/api/v1/local-users/" + target.userId() + "/disable"))
                .andExpect(status().isOk());
    }
}
