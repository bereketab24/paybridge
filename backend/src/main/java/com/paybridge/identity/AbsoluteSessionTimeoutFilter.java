package com.paybridge.identity;

import com.paybridge.platform.SecurityEvents;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Ends a session 8 hours after login however active it is (SR-04). The 15-minute idle timeout is
 * enforced by the session store itself.
 */
class AbsoluteSessionTimeoutFilter extends OncePerRequestFilter {

    static final Duration ABSOLUTE_TIMEOUT = Duration.ofHours(8);

    private final Clock clock;
    private final SecurityEvents events;

    AbsoluteSessionTimeoutFilter(Clock clock, SecurityEvents events) {
        this.clock = clock;
        this.events = events;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        if (session != null && session.getAttribute(SessionAttributes.AUTHENTICATED_AT) instanceof Long at
                && clock.millis() - at > ABSOLUTE_TIMEOUT.toMillis()) {
            events.success("session_expired", Map.of("reason", "absolute_timeout"));
            session.invalidate();
            SecurityContextHolder.clearContext();
            ProblemResponses.write(response, 401, "Unauthorized", "Your session has expired. Please log in again.");
            return;
        }
        chain.doFilter(request, response);
    }
}
