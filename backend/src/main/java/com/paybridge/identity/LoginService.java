package com.paybridge.identity;

import com.paybridge.platform.Masking;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.SecurityEvents;
import java.io.Serial;
import java.time.Clock;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Two-step login (SR-01 to SR-03): password first, then a TOTP code. Every failure produces the same
 * generic response, whether the email is unknown, the password wrong or the account locked.
 */
@Service
class LoginService {

    private final UserRepository users;
    private final PasswordHasher hasher;
    private final SecretCipher cipher;
    private final SecurityEvents events;
    private final Clock clock;

    LoginService(UserRepository users, PasswordHasher hasher, SecretCipher cipher, SecurityEvents events, Clock clock) {
        this.users = users;
        this.hasher = hasher;
        this.cipher = cipher;
        this.events = events;
        this.clock = clock;
    }

    static String totpOwner(UUID userId) {
        return "user:" + userId;
    }

    /** @return the user id when the password is right and the account may log in */
    @Transactional(noRollbackFor = InvalidCredentialsException.class)
    UUID verifyPassword(String email, String password) {
        Optional<UserAccount> found = users.findByEmail(email);
        if (found.isEmpty()) {
            hasher.dummyVerify(password);
            events.failure("login_password", Map.of("reason", "unknown_user", "email", Masking.email(email)));
            throw new InvalidCredentialsException();
        }
        UserAccount user = found.get();
        boolean correct = hasher.matches(password, user.passwordHash());
        if (user.locked() || !user.active() || !merchantActive(user)) {
            events.failure("login_password", Map.of("reason", user.locked() ? "locked" : "disabled", "user", user.id()));
            throw new InvalidCredentialsException();
        }
        if (!correct) {
            recordFailure(user.id(), "login_password");
            throw new InvalidCredentialsException();
        }
        events.success("login_password", Map.of("user", user.id()));
        return user.id();
    }

    /** Second step: completes login and returns the principal to store in the new session. */
    @Transactional(noRollbackFor = InvalidCredentialsException.class)
    PayBridgePrincipal completeMfa(UUID userId, String code) {
        UserAccount user = verifyCode(userId, code, "login_mfa");
        users.resetFailures(user.id());
        events.success("login", Map.of("user", user.id(), "role", user.role()));
        return new PayBridgePrincipal(user.id(), user.merchantId(), user.role(), user.email());
    }

    /** Step-up for sensitive operations (SR-13): a fresh code, even inside an active session. */
    @Transactional(noRollbackFor = InvalidCredentialsException.class)
    void verifyStepUp(UUID userId, String code) {
        verifyCode(userId, code, "step_up");
        events.success("step_up", Map.of("user", userId));
    }

    private UserAccount verifyCode(UUID userId, String code, String eventType) {
        UserAccount user = users.findById(userId).orElseThrow(InvalidCredentialsException::new);
        if (user.locked() || !user.active() || !merchantActive(user)) {
            events.failure(eventType, Map.of("reason", "locked_or_disabled", "user", user.id()));
            throw new InvalidCredentialsException();
        }
        String secret = cipher.decrypt(user.totpSecret(), totpOwner(user.id()));
        long step = Totp.verify(secret, code, clock.instant().getEpochSecond(), user.lastTotpStep());
        if (step < 0 || !users.consumeTotpStep(user.id(), step)) {
            recordFailure(user.id(), eventType);
            throw new InvalidCredentialsException();
        }
        return user;
    }

    private boolean merchantActive(UserAccount user) {
        return user.merchantId() == null || users.merchantActive(user.merchantId());
    }

    private void recordFailure(UUID userId, String eventType) {
        boolean locked = users.recordFailure(userId);
        events.failure(eventType, Map.of("reason", "invalid_credentials", "user", userId));
        if (locked) {
            events.failure("account_locked", Map.of("user", userId));
        }
    }

    static final class InvalidCredentialsException extends ResponseStatusException {

        @Serial
        private static final long serialVersionUID = 1L;

        InvalidCredentialsException() {
            super(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        }
    }
}
