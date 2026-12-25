package com.smartaxus.vpn.cloud.config;

import java.time.Clock;
import java.util.Arrays;

import com.smartaxus.vpn.cloud.auth.AdminRole;
import com.smartaxus.vpn.cloud.auth.AuditLogoutHandler;
import com.smartaxus.vpn.cloud.auth.SessionGuardFilter;
import com.smartaxus.vpn.cloud.device.DeviceTokenAuthenticationFilter;
import com.smartaxus.vpn.cloud.device.DeviceTokenVerifier;
import com.smartaxus.vpn.cloud.server.ServerTokenAuthenticationFilter;
import com.smartaxus.vpn.cloud.server.ServerTokenVerifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;

/**
 * Four filter chains, and nothing is reachable that is not listed here:
 * <ol>
 * <li>{@code /api/device/**}: devices. Stateless. Enrollment is open (the enrollment code and the
 * proof are the credential); the other endpoints need a device-signed token, checked on every
 * request.</li>
 * <li>{@code /api/server/**}: Local Servers (D-SVPN-024). Stateless, like the device chain, with its
 * own token type and audience: registration is open (the server code and the proof are the
 * credential); the other endpoints need a server-signed token.</li>
 * <li>{@code /api/v1/**}: the tenant console. Session cookie plus CSRF token. Sign-in and the CSRF
 * endpoint are open; everything else needs a signed-in console user, is checked against the user's
 * current row on every request ({@link SessionGuardFilter}), and needs the permission its handler
 * declares (AccessInterceptor).</li>
 * <li>Everything else: only the health check is open.</li>
 * </ol>
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfig {

    public static final String SESSION_COOKIE = "SMARTVPN_SESSION";

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    /**
     * Sign-in is done by AuthService and DeviceTokenVerifier, not by Spring Security's own
     * mechanisms. This bean refuses everything, and its presence keeps Spring Boot from creating a
     * default user with a generated password.
     */
    @Bean
    AuthenticationManager authenticationManager() {
        return authentication -> {
            throw new BadCredentialsException("Not supported");
        };
    }

    @Bean
    SecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    /**
     * The CSRF cookie has the same Secure setting as the session cookie, whatever the request looked
     * like: behind a TLS-terminating proxy the API itself sees plain HTTP.
     */
    @Bean
    CookieCsrfTokenRepository csrfTokenRepository(
            @Value("${server.servlet.session.cookie.secure:true}") boolean secure) {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieCustomizer(cookie -> cookie.path("/").sameSite("Strict").secure(secure));
        return repository;
    }

    /** Replaces the CSRF token after sign-in. */
    @Bean
    CsrfAuthenticationStrategy csrfRotation(CookieCsrfTokenRepository csrfTokenRepository) {
        CsrfAuthenticationStrategy strategy = new CsrfAuthenticationStrategy(csrfTokenRepository);
        strategy.setRequestHandler(new SpaCsrfTokenRequestHandler());
        return strategy;
    }

    @Bean
    @Order(1)
    SecurityFilterChain deviceApi(HttpSecurity http, DeviceTokenVerifier verifier, JsonErrorWriter errors,
            CloudProperties properties) throws Exception {
        http.securityMatcher("/api/device/**")
                .addFilterBefore(new RequestSizeFilter(properties.security().maxRequestBytes(), errors),
                        SecurityContextHolderFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.POST, DeviceTokenAuthenticationFilter.ENROLL_PATH).permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/device/v1/status", "/api/device/v1/config")
                        .hasRole("DEVICE")
                        .requestMatchers(HttpMethod.PUT, "/api/device/v1/endpoint").hasRole("DEVICE")
                        .anyRequest().denyAll())
                .addFilterBefore(new DeviceTokenAuthenticationFilter(verifier, errors),
                        AnonymousAuthenticationFilter.class)
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(c -> c.securityContextRepository(new RequestAttributeSecurityContextRepository()))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(e -> e
                        .authenticationEntryPoint((request, response, ex) -> errors.write(response,
                                HttpStatus.UNAUTHORIZED, "unauthorized", "A device token is required."))
                        .accessDeniedHandler(errors.accessDeniedHandler()));
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain serverApi(HttpSecurity http, ServerTokenVerifier verifier, JsonErrorWriter errors,
            CloudProperties properties) throws Exception {
        http.securityMatcher("/api/server/**")
                .addFilterBefore(new RequestSizeFilter(properties.security().maxRequestBytes(), errors),
                        SecurityContextHolderFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.POST, ServerTokenAuthenticationFilter.REGISTER_PATH).permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/server/v1/status").hasRole("SERVER")
                        // The device list (slice 2.2); the service also requires an approved server.
                        .requestMatchers(HttpMethod.GET, "/api/server/v1/snapshot", "/api/server/v1/snapshot/**")
                        .hasRole("SERVER")
                        .anyRequest().denyAll())
                .addFilterBefore(new ServerTokenAuthenticationFilter(verifier, errors),
                        AnonymousAuthenticationFilter.class)
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(c -> c.securityContextRepository(new RequestAttributeSecurityContextRepository()))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(e -> e
                        .authenticationEntryPoint((request, response, ex) -> errors.write(response,
                                HttpStatus.UNAUTHORIZED, "unauthorized", "A server token is required."))
                        .accessDeniedHandler(errors.accessDeniedHandler()));
        return http.build();
    }

    @Bean
    @Order(3)
    SecurityFilterChain consoleApi(HttpSecurity http, JsonErrorWriter errors,
            CookieCsrfTokenRepository csrfTokenRepository, SecurityContextRepository securityContextRepository,
            AuditLogoutHandler auditLogoutHandler, JdbcClient jdbc, Clock clock, CloudProperties properties)
            throws Exception {
        http.securityMatcher("/api/v1/**")
                .addFilterBefore(new RequestSizeFilter(properties.security().maxRequestBytes(), errors),
                        SecurityContextHolderFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/api/v1/auth/csrf").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/login").permitAll()
                        // Any console role signs in here. What each role may do is declared per endpoint
                        // (@Access) and refused by default.
                        .anyRequest().hasAnyRole(Arrays.stream(AdminRole.values()).map(Enum::name)
                                .toArray(String[]::new)))
                .addFilterAfter(new SessionGuardFilter(jdbc, clock, properties.security().sessionMaxAge(), errors),
                        LogoutFilter.class)
                .csrf(c -> c
                        .csrfTokenRepository(csrfTokenRepository)
                        .csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler()))
                .securityContext(c -> c.securityContextRepository(securityContextRepository))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(logout -> logout
                        .logoutUrl("/api/v1/auth/logout")
                        .addLogoutHandler(auditLogoutHandler)
                        .logoutSuccessHandler(new HttpStatusReturningLogoutSuccessHandler(HttpStatus.NO_CONTENT))
                        .deleteCookies(SESSION_COOKIE))
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(errors.entryPoint())
                        .accessDeniedHandler(errors.accessDeniedHandler()));
        return http.build();
    }

    @Bean
    @Order(4)
    SecurityFilterChain everythingElse(HttpSecurity http, JsonErrorWriter errors) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/actuator/health", "/actuator/health/**", "/error").permitAll()
                        .anyRequest().denyAll())
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(errors.entryPoint())
                        .accessDeniedHandler(errors.accessDeniedHandler()));
        return http.build();
    }
}
