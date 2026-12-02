package com.paybridge.identity;

import com.paybridge.platform.BearerAuthenticator;
import com.paybridge.platform.SecurityEvents;
import jakarta.servlet.DispatcherType;
import java.time.Clock;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

/**
 * Central web security configuration (SR-04, SR-05, D3 in the threat model).
 *
 * <p>Deny by default: a request no rule allows is refused. Each endpoint below is listed explicitly,
 * and method-level {@code @PreAuthorize} rules apply the permission matrix on top.
 */
@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
class SecurityConfiguration {

    @Bean
    HttpSessionSecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, HttpSessionSecurityContextRepository contextRepository,
                                            RateLimiter rateLimiter, SecurityEvents events, Clock clock,
                                            BearerAuthenticator bearerAuthenticator) throws Exception {
        http
            .securityContext(context -> context.securityContextRepository(contextRepository))
            .authorizeHttpRequests(auth -> auth
                .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                .requestMatchers(HttpMethod.GET, "/actuator/health", "/api/auth/csrf").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/auth/login", "/api/auth/mfa",
                    "/api/invitations/accept", "/api/invitations/confirm",
                    "/api/password-reset/request", "/api/password-reset/complete",
                    "/api/mfa-reset/accept", "/api/mfa-reset/confirm").permitAll()
                // Stripe webhooks: authenticated by their signature, never by a session (SR-10).
                .requestMatchers(HttpMethod.POST, "/api/webhooks/stripe", "/api/webhooks/stripe/connect").permitAll()
                .requestMatchers("/api/**").authenticated()
                .anyRequest().denyAll())
            // SR-04: CSRF tokens for the single-page dashboard (cookie read by the SPA, sent back in a header).
            // API clients authenticate with a key in a header that a browser never adds on its own, so
            // cross-site request forgery does not apply to them.
            .csrf(csrf -> csrf.spa()
                .ignoringRequestMatchers(BearerTokenFilter::hasBearer)
                .ignoringRequestMatchers("/api/webhooks/stripe", "/api/webhooks/stripe/connect"))
            .sessionManagement(session -> session.sessionFixation(fixation -> fixation.changeSessionId()))
            .exceptionHandling(ex -> ex
                // Unauthenticated callers get a bare 401, never a login page or a redirect.
                .authenticationEntryPoint((request, response, e) ->
                    ProblemResponses.write(response, 401, "Unauthorized", "Authentication required"))
                .accessDeniedHandler((request, response, e) -> {
                    events.failure("authorization_denied", Map.of("path", request.getRequestURI()));
                    ProblemResponses.write(response, 403, "Forbidden", "Access denied");
                }))
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
                .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER)))
            .addFilterBefore(new AuthRateLimitFilter(rateLimiter, events), CsrfFilter.class)
            .addFilterAfter(new AbsoluteSessionTimeoutFilter(clock, events), SecurityContextHolderFilter.class)
            .addFilterBefore(new BearerTokenFilter(bearerAuthenticator, rateLimiter, events), CsrfFilter.class)
            .httpBasic(AbstractHttpConfigurer::disable)
            .formLogin(AbstractHttpConfigurer::disable)
            .logout(AbstractHttpConfigurer::disable);
        return http.build();
    }

    /**
     * Login is handled by {@link AuthController}, not Spring's form login. Declaring this bean stops
     * Spring Boot from creating a default user and printing its generated password to the log (SR-16).
     */
    @Bean
    UserDetailsService userDetailsService() {
        return username -> {
            throw new UsernameNotFoundException("Form login is disabled");
        };
    }
}
