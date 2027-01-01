package com.techStack.authSys.config.security;

import com.techStack.authSys.auth.filter.CustomAccessDeniedHandler;
import com.techStack.authSys.auth.filter.FirebaseAuthFilter;
import com.techStack.authSys.auth.filter.ForcePasswordChangeFilter;
import com.techStack.authSys.auth.firebase.FirebaseSecurityContextRepository;
import com.techStack.authSys.security.incident.SecurityIncidentService;
import com.techStack.authSys.security.incident.SuperAdminSecurityFilter;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.config.annotation.method.configuration.EnableReactiveMethodSecurity;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;

import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

@Configuration
@EnableWebFluxSecurity
@EnableReactiveMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final FirebaseSecurityContextRepository securityContextRepository;
    private final CustomAuthenticationEntryPoint authenticationEntryPoint;
    private final CustomAccessDeniedHandler accessDeniedHandler;

    private final SecurityIncidentService securityIncidentService;
    private final Environment environment;
    private final Clock clock;

    private static final String[] SIGNED_IN = {"USER", "MANAGER", "OPERATOR", "ADMIN", "SUPER_ADMIN"};

    @Value("${app.cors.allowed-origins}")
    private String allowedOrigins;

    @Bean
    public FirebaseAuthFilter firebaseAuthFilter(
            RateLimitProperties rateLimitProperties,
            MeterRegistry meterRegistry,
            Clock clock
    ) {
        return new FirebaseAuthFilter(rateLimitProperties, meterRegistry, clock);
    }

    @Bean
    public ForcePasswordChangeFilter forcePasswordChangeFilter() {
        return new ForcePasswordChangeFilter(clock);
    }

    @Bean
    public SuperAdminSecurityFilter superAdminSecurityFilter() {
        return new SuperAdminSecurityFilter(securityIncidentService, environment);
    }

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(
            ServerHttpSecurity http,
            FirebaseAuthFilter firebaseAuthFilter,
            ForcePasswordChangeFilter forcePasswordChangeFilter,
            SuperAdminSecurityFilter superAdminSecurityFilter
    ) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)
                // Replace your whole .authorizeExchange(...) block with this.
// Spring Security uses the FIRST matching rule, so order matters:
// specific rules first, broad staff rules (/api/admin/**, /api/payments/**) after them.
//
// Declare once, near the top of the class:
//     private static final String[] SIGNED_IN =
//             {"USER", "MANAGER", "OPERATOR", "ADMIN", "SUPER_ADMIN"};

                .authorizeExchange(exchange -> exchange
                        .pathMatchers(HttpMethod.OPTIONS, "/**").permitAll()

                        // health only (Render and uptime checks); the rest of actuator is locked
                        .pathMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .pathMatchers("/actuator/**").hasRole("SUPER_ADMIN")

                        .pathMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**", "/webjars/**").permitAll() // remove in prod
                        .pathMatchers("/favicon.ico", "/static/**", "/css/**", "/js/**", "/images/**").permitAll()

                        // ── public auth ────────────────────────────────────────────────
                        .pathMatchers(
                                "/api/auth/login", "/api/auth/register", "/api/auth/verify-email",
                                "/api/auth/resend-verification", "/api/auth/check-email", "/api/auth/logout",
                                "/api/auth/refresh", "/api/auth/first-time-setup/**", "/api/auth/login-otp/**",
                                "/api/otp/**", "/api/password-reset/**", "/api/auth/sso/redeem",
                                "/api/super-admin/register", "/api/super-admin/login"
                        ).permitAll()
                        .pathMatchers(HttpMethod.POST, "/api/auth/sso/handoff-code").authenticated()

                        // ── Safaricom callback: no token. Protected by the secret path segment
                        //    plus verification against Daraja, not by login. Must sit ABOVE /api/payments/**.
                        .pathMatchers(HttpMethod.POST, "/api/payments/mpesa/callback/**").permitAll()

                        // ── public catalogue and the customer's own data ───────────────
                        .pathMatchers(HttpMethod.GET, "/api/tours/admin/**").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER", "OPERATOR")
                        .pathMatchers(HttpMethod.GET, "/api/tours/*/enquiries").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER", "OPERATOR")
                        .pathMatchers(HttpMethod.GET, "/api/tours", "/api/tours/**").permitAll()
                        .pathMatchers(HttpMethod.POST, "/api/tours/*/enquiries").authenticated()

                        // customer portal: enquiries, quotes, payment claims, payment details (/api/me/**)
                        .pathMatchers(HttpMethod.GET, "/api/auth/me").authenticated()
                        .pathMatchers("/api/me/**").hasAnyRole(SIGNED_IN)
                        .pathMatchers(HttpMethod.GET, "/api/access/my-permissions").authenticated()

                        // customer bookings (the rule that was missing: "My bookings" 403)
                        .pathMatchers(HttpMethod.GET, "/api/bookings/me", "/api/bookings/me/**").hasAnyRole(SIGNED_IN)

                        // customer M-Pesa flow (only registered when payments.mpesa.enabled=true)
                        .pathMatchers(HttpMethod.POST, "/api/payments/mpesa/stk-push").hasAnyRole(SIGNED_IN)
                        .pathMatchers(HttpMethod.GET,
                                "/api/payments/mpesa/preview", "/api/payments/mpesa/fx-quote")
                        .hasAnyRole(SIGNED_IN)
                        .pathMatchers(HttpMethod.GET,
                                "/api/payments/*/status", "/api/payments/me", "/api/payments/my", "/api/payments/my/**")
                        .hasAnyRole(SIGNED_IN)

                        // profile and account
                        .pathMatchers("/api/users/**", "/api/user/profile/**").hasAnyRole(SIGNED_IN)

                        // ── staff: most restrictive first ──────────────────────────────
                        .pathMatchers("/api/super-admin/**", "/api/admin/security/**",
                                "/api/admin/database/**", "/api/admin/disaster-recovery/**").hasRole("SUPER_ADMIN")
                        .pathMatchers("/api/admin/bootstrap/**", "/api/admin/system/**",
                                "/api/admin/audit-logs/**", "/api/admin/access/**").hasAnyRole("SUPER_ADMIN", "ADMIN")
                        .pathMatchers("/api/admin/analytics/**").hasAnyRole("SUPER_ADMIN", "ADMIN")

                        // enquiry queue is worked by more than ADMIN: must precede /api/admin/**
                        .pathMatchers("/api/admin/enquiries/**").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER", "OPERATOR")
                        .pathMatchers("/api/admin/whatsapp-enquiries").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER", "OPERATOR")

                        // money-moving booking actions: ADMIN only until these endpoints are removed
                        .pathMatchers(HttpMethod.POST, "/api/bookings/*/payments", "/api/bookings/*/confirm")
                        .hasAnyRole("SUPER_ADMIN", "ADMIN")

                        .pathMatchers(HttpMethod.POST, "/api/tours").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER")
                        .pathMatchers(HttpMethod.PUT, "/api/tours/**").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER")
                        .pathMatchers(HttpMethod.DELETE, "/api/tours/**").hasAnyRole("SUPER_ADMIN", "ADMIN")

                        // everything else under these prefixes: admin only (payment verification lives here)
                        .pathMatchers("/api/tokens/**", "/api/logs/**", "/api/admin/**",
                                "/api/payments/**", "/api/revenue/**").hasAnyRole("SUPER_ADMIN", "ADMIN")
                        .pathMatchers("/api/manager/**").hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER")

                        // everything not listed: staff only (so a missing customer rule shows up as a 403)
                        .anyExchange().hasAnyRole("SUPER_ADMIN", "ADMIN", "MANAGER", "OPERATOR")
                )
                .exceptionHandling(handling -> handling
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                )
                .securityContextRepository(securityContextRepository)
                .addFilterBefore(firebaseAuthFilter, SecurityWebFiltersOrder.AUTHENTICATION)
                .addFilterAfter(forcePasswordChangeFilter, SecurityWebFiltersOrder.AUTHENTICATION)
                .addFilterAfter(superAdminSecurityFilter, SecurityWebFiltersOrder.AUTHENTICATION)
                .build();
    }
    // ✅ CORS Configuration Source for WebFlux
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();

        configuration.setAllowedOrigins(Arrays.asList(
                allowedOrigins.split(",")
        ));

        configuration.setAllowedMethods(Arrays.asList(
                "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"
        ));

        configuration.setAllowedHeaders(List.of("*"));

        configuration.setExposedHeaders(Arrays.asList(
                "Authorization",
                "Refresh-Token"
        ));

        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source =
                new UrlBasedCorsConfigurationSource();

        source.registerCorsConfiguration("/**", configuration);

        return source;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public RoleHierarchy roleHierarchy() {
        RoleHierarchyImpl hierarchy = new RoleHierarchyImpl();
        hierarchy.setHierarchy(
                "ROLE_SUPER_ADMIN > ROLE_ADMIN > ROLE_OPERATOR > ROLE_MANAGER > ROLE_USER > ROLE_GUEST"
        );
        return hierarchy;
    }

    @Bean
    public Bucket rateLimiter() {
        return Bucket.builder()
                .addLimit(Bandwidth.classic(10, Refill.intervally(10, Duration.ofSeconds(1))))
                .build(); // ✅ Local bucket builder
    }
}