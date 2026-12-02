package com.paybridge.identity;

import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.Role;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.StepUp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Login, MFA, step-up and logout (SR-01 to SR-04, SR-13). The session ID is replaced at every privilege
 * change: when the password is accepted, when MFA completes, and after a step-up.
 */
@RestController
@RequestMapping("/api/auth")
class AuthController {

    private static final Duration PENDING_MFA_TTL = Duration.ofMinutes(5);

    private final LoginService login;
    private final HttpSessionSecurityContextRepository contextRepository;
    private final SecurityEvents events;
    private final Clock clock;

    AuthController(LoginService login, HttpSessionSecurityContextRepository contextRepository,
                   SecurityEvents events, Clock clock) {
        this.login = login;
        this.contextRepository = contextRepository;
        this.events = events;
        this.clock = clock;
    }

    /**
     * Called once by the dashboard on load. Tokens are generated lazily, so reading the value here is
     * what makes Spring Security issue the XSRF-TOKEN cookie; the SPA echoes the cookie in a header.
     */
    @GetMapping("/csrf")
    Map<String, String> csrf(CsrfToken token) {
        token.getToken();
        return Map.of("headerName", token.getHeaderName());
    }

    @PostMapping("/login")
    Map<String, Boolean> login(@Valid @RequestBody LoginRequest body, HttpServletRequest request) {
        UUID userId = login.verifyPassword(body.email(), body.password());
        HttpSession old = request.getSession(false);
        if (old != null) {
            old.invalidate();
        }
        SecurityContextHolder.clearContext();
        HttpSession session = request.getSession(true);
        session.setAttribute(SessionAttributes.PENDING_MFA_USER, userId);
        session.setAttribute(SessionAttributes.PENDING_MFA_AT, clock.millis());
        return Map.of("mfaRequired", true);
    }

    @PostMapping("/mfa")
    MeResponse mfa(@Valid @RequestBody CodeRequest body, HttpServletRequest request, HttpServletResponse response) {
        HttpSession session = request.getSession(false);
        if (session == null || !(session.getAttribute(SessionAttributes.PENDING_MFA_USER) instanceof UUID userId)
                || !(session.getAttribute(SessionAttributes.PENDING_MFA_AT) instanceof Long at)
                || clock.millis() - at > PENDING_MFA_TTL.toMillis()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        }
        PayBridgePrincipal principal = login.completeMfa(userId, body.code());
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
            principal, null, List.of(new SimpleGrantedAuthority(principal.role().authority()))));
        SecurityContextHolder.setContext(context);
        request.changeSessionId();
        session.removeAttribute(SessionAttributes.PENDING_MFA_USER);
        session.removeAttribute(SessionAttributes.PENDING_MFA_AT);
        session.setAttribute(SessionAttributes.AUTHENTICATED_AT, clock.millis());
        contextRepository.saveContext(context, request, response);
        return MeResponse.of(principal);
    }

    @PostMapping("/step-up")
    @PreAuthorize("isAuthenticated()")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void stepUp(@Valid @RequestBody CodeRequest body, HttpServletRequest request) {
        PayBridgePrincipal principal = CurrentPrincipal.require();
        if (principal.role() == Role.API_CLIENT) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
        login.verifyStepUp(principal.subjectId(), body.code());
        request.getSession().setAttribute(StepUp.SESSION_ATTRIBUTE, clock.millis());
        request.changeSessionId();
    }

    @PostMapping("/logout")
    @PreAuthorize("isAuthenticated()")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(HttpServletRequest request) {
        events.success("logout", Map.of());
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    MeResponse me() {
        return MeResponse.of(CurrentPrincipal.require());
    }

    record LoginRequest(@NotBlank @Email @Size(max = 254) String email,
                        @NotBlank @Size(max = PasswordPolicy.MAX_LENGTH * 4) String password) {
    }

    record CodeRequest(@NotBlank @Pattern(regexp = "\\d{6}") String code) {
    }

    record MeResponse(UUID id, String email, Role role, UUID merchantId) {
        static MeResponse of(PayBridgePrincipal principal) {
            return new MeResponse(principal.subjectId(), principal.label(), principal.role(), principal.merchantId());
        }
    }
}
