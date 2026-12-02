package com.paybridge.platform;

import jakarta.servlet.http.HttpSession;
import java.io.Serial;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.ErrorResponseException;

/**
 * Step-up authentication for sensitive operations (SR-13): payout changes, API key creation and role
 * changes need a TOTP code entered in the last five minutes, even inside an active session.
 */
public final class StepUp {

    public static final String SESSION_ATTRIBUTE = "paybridge.stepUpAt";
    public static final Duration WINDOW = Duration.ofMinutes(5);

    private StepUp() {
    }

    public static void requireFresh(HttpSession session, Clock clock) {
        Object value = session == null ? null : session.getAttribute(SESSION_ATTRIBUTE);
        if (!(value instanceof Long at) || clock.millis() - at > WINDOW.toMillis()) {
            throw new StepUpRequiredException();
        }
    }

    /** Returned as 401 with a problem type the dashboard recognises and answers with a TOTP prompt. */
    public static final class StepUpRequiredException extends ErrorResponseException {

        @Serial
        private static final long serialVersionUID = 1L;

        StepUpRequiredException() {
            super(HttpStatus.UNAUTHORIZED, problem(), null);
        }

        private static ProblemDetail problem() {
            ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED,
                "Confirm with a fresh authenticator code to continue");
            problem.setType(URI.create("urn:paybridge:problem:step-up-required"));
            return problem;
        }
    }
}
