package com.smartaxus.vpn.local.config;

import java.time.Clock;
import java.util.Arrays;

import com.smartaxus.vpn.local.auth.AdminRole;
import com.smartaxus.vpn.local.auth.AuditLogoutHandler;
import com.smartaxus.vpn.local.auth.SessionGuardFilter;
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
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;

/**
 * Two filter chains, and nothing is reachable that is not listed here:
 * <ol>
 * <li>{@code /api/v1/**}: the local dashboard. Session cookie plus CSRF token. Sign-in and the CSRF
 * endpoint are open; everything else needs a signed-in local user, is checked against the user's
 * current row on every request ({@link SessionGuardFilter}), and needs the permission its handler
 * declares (AccessInterceptor).</li>
 * <li>Everything else: only the health check is open.</li>
 * </ol>
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfig {

    /**
     * Not Cloud's cookie name: browsers keep cookies per host, not per port, so on one development
     * machine the Cloud console and the local dashboard would otherwise sign each other out.
     */
    public static final String SESSION_COOKIE = "SMARTVPN_LOCAL_SESSION";

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    /**
     * Sign-in is done by AuthService, not by Spring Security's own mechanisms. This bean refuses
     * everything, and its presence keeps Spring Boot from creating a default user with a generated
     * password.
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
    SecurityFilterChain dashboardApi(HttpSecurity http, JsonErrorWriter errors,
            CookieCsrfTokenRepository csrfTokenRepository, SecurityContextRepository securityContextRepository,
            AuditLogoutHandler auditLogoutHandler, JdbcClient jdbc, Clock clock, LocalProperties properties)
            throws Exception {
        http.securityMatcher("/api/v1/**")
                .addFilterBefore(new RequestSizeFilter(properties.security().maxRequestBytes(), errors),
                        SecurityContextHolderFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/api/v1/auth/csrf").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/login").permitAll()
                        // Any local role signs in here. What each role may do is declared per endpoint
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
    @Order(2)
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
