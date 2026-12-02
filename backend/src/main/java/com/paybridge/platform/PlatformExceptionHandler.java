package com.paybridge.platform;

import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Generic RFC 9457 error bodies (SR-15): no stack traces, SQL, class names or internal messages ever
 * leave the server. Unexpected errors return only a correlation id that matches the server log entry.
 */
@RestControllerAdvice
class PlatformExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(PlatformExceptionHandler.class);

    private final SecurityEvents securityEvents;

    PlatformExceptionHandler(SecurityEvents securityEvents) {
        this.securityEvents = securityEvents;
    }

    @ExceptionHandler(AccessDeniedException.class)
    ProblemDetail accessDenied() {
        securityEvents.failure("authorization_denied", Map.of());
        return ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, "Access denied");
    }

    @ExceptionHandler(Exception.class)
    ProblemDetail unexpected(Exception exception) {
        String correlationId = MDC.get(CorrelationIdFilter.MDC_KEY);
        LOG.error("Unhandled exception [correlationId={}]", correlationId, exception);
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR,
            "An unexpected error occurred");
        problem.setProperty("correlationId", correlationId);
        return problem;
    }
}
