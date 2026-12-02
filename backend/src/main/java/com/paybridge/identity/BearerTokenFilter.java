package com.paybridge.identity;

import com.paybridge.platform.BearerAuthenticator;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.SecurityEvents;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates merchant backends by API key (SR-12): {@code Authorization: Bearer pb_test_...}.
 *
 * <p>The authentication lives only for this request and is never written to a session. A request
 * that presents a key is judged by that key alone: an invalid key is rejected even if a session cookie
 * is also present. Failures are rate limited per client.
 */
class BearerTokenFilter extends OncePerRequestFilter {

    static final String PREFIX = "Bearer ";
    static final int FAILURES_PER_MINUTE = 20;

    private final BearerAuthenticator authenticator;
    private final RateLimiter limiter;
    private final SecurityEvents events;
    private final SecurityContextHolderStrategy contexts = SecurityContextHolder.getContextHolderStrategy();

    BearerTokenFilter(BearerAuthenticator authenticator, RateLimiter limiter, SecurityEvents events) {
        this.authenticator = authenticator;
        this.limiter = limiter;
        this.events = events;
    }

    static boolean hasBearer(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        return header != null && header.startsWith(PREFIX);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !hasBearer(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String credential = request.getHeader("Authorization").substring(PREFIX.length()).trim();
        Optional<PayBridgePrincipal> principal = authenticator.authenticate(credential);
        if (principal.isEmpty()) {
            events.failure("api_key_rejected", Map.of("path", request.getRequestURI()));
            if (!limiter.tryAcquire("bearer-failure:" + request.getRemoteAddr(), FAILURES_PER_MINUTE)) {
                ProblemResponses.write(response, 429, "Too Many Requests", "Too many attempts. Try again in a minute.");
            } else {
                ProblemResponses.write(response, 401, "Unauthorized", "Authentication required");
            }
            return;
        }
        SecurityContext context = contexts.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal.get(), null,
            List.of(new SimpleGrantedAuthority(principal.get().role().authority()))));
        contexts.setContext(context);
        try {
            chain.doFilter(request, response);
        } finally {
            contexts.clearContext();
        }
    }
}
