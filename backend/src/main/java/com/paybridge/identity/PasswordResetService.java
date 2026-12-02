package com.paybridge.identity;

import com.paybridge.platform.Masking;
import com.paybridge.platform.Notifier;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.Tokens;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.task.TaskExecutor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Password reset (SR-01): single-use 256-bit tokens stored hashed, valid for 30 minutes. Completing a
 * reset ends every session of the account, and the next login still needs the authenticator.
 */
@Service
class PasswordResetService {

    static final int VALID_MINUTES = 30;

    private final JdbcClient jdbc;
    private final UserRepository users;
    private final PasswordPolicy policy;
    private final PasswordHasher hasher;
    private final SessionRevoker sessions;
    private final Notifier notifier;
    private final TaskExecutor executor;
    private final SecurityEvents events;
    private final String publicUrl;

    PasswordResetService(JdbcClient jdbc, UserRepository users, PasswordPolicy policy, PasswordHasher hasher,
                         SessionRevoker sessions, Notifier notifier,
                         @Qualifier("applicationTaskExecutor") TaskExecutor executor, SecurityEvents events,
                         @Value("${paybridge.public-url}") String publicUrl) {
        this.jdbc = jdbc;
        this.users = users;
        this.policy = policy;
        this.hasher = hasher;
        this.sessions = sessions;
        this.notifier = notifier;
        this.executor = executor;
        this.events = events;
        this.publicUrl = publicUrl;
    }

    /**
     * Always completes the same way, whether or not the email exists. Mail is sent in the background so
     * response time does not reveal registered emails (SR-01 acceptance criterion 4).
     */
    @Transactional
    void request(String email) {
        users.findByEmail(email).filter(UserAccount::active).ifPresentOrElse(user -> {
            String token = Tokens.newToken();
            jdbc.sql("""
                    INSERT INTO password_reset_tokens (id, token_hash, user_id, expires_at)
                    VALUES (:id, :hash, :userId, now() + make_interval(mins => :minutes))
                    """)
                .param("id", UUID.randomUUID()).param("hash", Tokens.sha256Hex(token))
                .param("userId", user.id()).param("minutes", VALID_MINUTES)
                .update();
            String to = user.email();
            executor.execute(() -> notifier.send(to, "Reset your PayBridge password",
                "Use this link within " + VALID_MINUTES + " minutes:\n" + publicUrl + "/reset-password#token=" + token));
            events.success("password_reset_requested", Map.of("user", user.id()));
        }, () -> events.failure("password_reset_requested", Map.of("reason", "unknown_user", "email", Masking.email(email))));
    }

    @Transactional
    void complete(String token, String newPassword) {
        UUID userId = jdbc.sql("""
                SELECT user_id FROM password_reset_tokens
                WHERE token_hash = :hash AND used_at IS NULL AND expires_at > now()
                FOR UPDATE
                """)
            .param("hash", Tokens.sha256Hex(token == null ? "" : token))
            .query(UUID.class).optional()
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST,
                "This reset link is invalid, expired or already used"));
        policy.validate(newPassword);
        users.updatePassword(userId, hasher.hash(newPassword));
        // Spending one token spends them all: an older link in the inbox stops working too.
        jdbc.sql("UPDATE password_reset_tokens SET used_at = now() WHERE user_id = :userId AND used_at IS NULL")
            .param("userId", userId).update();
        sessions.revokeAll(userId);
        events.success("password_reset_completed", Map.of("user", userId));
    }
}
