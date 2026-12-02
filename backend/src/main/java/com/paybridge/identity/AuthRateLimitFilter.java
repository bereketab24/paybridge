package com.paybridge.identity;

import com.paybridge.platform.SecurityEvents;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.Set;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Per-IP limit on every endpoint that accepts a credential (SR-03, T06, T18): 20 attempts a minute,
 * then HTTP 429. Combined with account lockout, this caps credential stuffing from any one source.
 *
 * <p>The client IP is trustworthy only because nginx overwrites X-Forwarded-For and is the sole route
 * to the application.
 */
class AuthRateLimitFilter extends OncePerRequestFilter {

    static final int LIMIT_PER_MINUTE = 20;

    private static final Set<String> PATHS = Set.of(
        "/api/auth/login", "/api/auth/mfa", "/api/auth/step-up",
        "/api/invitations/accept", "/api/invitations/confirm",
        "/api/password-reset/request", "/api/password-reset/complete",
        "/api/mfa-reset/accept", "/api/mfa-reset/confirm");

    private final RateLimiter limiter;
    private final SecurityEvents events;

    AuthRateLimitFilter(RateLimiter limiter, SecurityEvents events) {
        this.limiter = limiter;
        this.events = events;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !"POST".equals(request.getMethod()) || !PATHS.contains(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!limiter.tryAcquire("auth:" + request.getRemoteAddr(), LIMIT_PER_MINUTE)) {
            events.failure("rate_limited", Map.of("path", request.getRequestURI()));
            ProblemResponses.write(response, 429, "Too Many Requests", "Too many attempts. Try again in a minute.");
            return;
        }
        chain.doFilter(request, response);
    }
}
