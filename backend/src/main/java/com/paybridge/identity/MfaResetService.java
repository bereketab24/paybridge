package com.paybridge.identity;

import com.paybridge.platform.Notifier;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.Tokens;
import java.io.Serial;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * MFA reset (SR-02). Starting a reset immediately replaces the user's authenticator secret with one
 * nobody knows and ends their sessions, so a lost or stolen phone stops working at once. The user then
 * proves their password and enrols a new authenticator through a single-use emailed link.
 */
@Service
class MfaResetService {

    static final int VALID_HOURS = 72;

    private final JdbcClient jdbc;
    private final UserRepository users;
    private final PasswordHasher hasher;
    private final SecretCipher cipher;
    private final SessionRevoker sessions;
    private final Notifier notifier;
    private final SecurityEvents events;
    private final Clock clock;
    private final String publicUrl;

    MfaResetService(JdbcClient jdbc, UserRepository users, PasswordHasher hasher, SecretCipher cipher,
                    SessionRevoker sessions, Notifier notifier, SecurityEvents events, Clock clock,
                    @Value("${paybridge.public-url}") String publicUrl) {
        this.jdbc = jdbc;
        this.users = users;
        this.hasher = hasher;
        this.cipher = cipher;
        this.sessions = sessions;
        this.notifier = notifier;
        this.events = events;
        this.clock = clock;
        this.publicUrl = publicUrl;
    }

    /** Runs inside the caller's transaction, which also writes the audit entry. */
    void start(UserAccount target, UUID requestedBy) {
        users.replaceTotpSecret(target.id(), cipher.encrypt(Totp.newSecret(), LoginService.totpOwner(target.id())),
            target.lastTotpStep());
        sessions.revokeAll(target.id());
        jdbc.sql("UPDATE mfa_reset_tokens SET used_at = now() WHERE user_id = :user AND used_at IS NULL")
            .param("user", target.id()).update();
        String token = Tokens.newToken();
        jdbc.sql("""
                INSERT INTO mfa_reset_tokens (id, token_hash, user_id, requested_by, expires_at)
                VALUES (:id, :hash, :user, :requestedBy, now() + make_interval(hours => :hours))
                """)
            .param("id", UUID.randomUUID()).param("hash", Tokens.sha256Hex(token)).param("user", target.id())
            .param("requestedBy", requestedBy).param("hours", VALID_HOURS)
            .update();
        notifier.send(target.email(), "Set up your PayBridge authenticator again",
            "Your authenticator was reset. Set up a new one within " + VALID_HOURS + " hours:\n"
                + publicUrl + "/mfa-reset#token=" + token);
        events.success("mfa_reset_started", Map.of("user", target.id()));
    }

    /** Step 1: the password proves the person holds the account, then a new secret is issued. */
    @Transactional(noRollbackFor = InvalidMfaResetException.class)
    InvitationService.Enrolment accept(String token, String password) {
        ResetToken reset = findOpen(token).orElseThrow(InvalidMfaResetException::new);
        UserAccount user = users.findById(reset.userId()).orElseThrow(InvalidMfaResetException::new);
        if (!user.active() || user.locked() || !hasher.matches(password, user.passwordHash())) {
            if (users.recordFailure(user.id())) {
                events.failure("account_locked", Map.of("user", user.id()));
            }
            events.failure("mfa_reset_accept", Map.of("user", user.id()));
            throw new InvalidMfaResetException();
        }
        String secret = Totp.newSecret();
        jdbc.sql("UPDATE mfa_reset_tokens SET pending_totp_secret = :secret WHERE id = :id")
            .param("secret", cipher.encrypt(secret, resetOwner(reset.id()))).param("id", reset.id()).update();
        return new InvitationService.Enrolment(Totp.otpauthUri(secret, user.email()), secret);
    }

    /** Step 2: a valid first code activates the new authenticator. */
    @Transactional
    void confirm(String token, String code) {
        ResetToken reset = findOpen(token).orElseThrow(InvalidMfaResetException::new);
        if (reset.pendingSecret() == null) {
            throw new InvalidMfaResetException();
        }
        String secret = cipher.decrypt(reset.pendingSecret(), resetOwner(reset.id()));
        long step = Totp.verify(secret, code, clock.instant().getEpochSecond(), 0);
        if (step < 0) {
            events.failure("mfa_reset_confirm", Map.of("user", reset.userId()));
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The authenticator code is not valid");
        }
        users.replaceTotpSecret(reset.userId(), cipher.encrypt(secret, LoginService.totpOwner(reset.userId())), step);
        users.resetFailures(reset.userId());
        jdbc.sql("UPDATE mfa_reset_tokens SET used_at = now(), pending_totp_secret = NULL WHERE user_id = :user AND used_at IS NULL")
            .param("user", reset.userId()).update();
        events.success("mfa_reset_completed", Map.of("user", reset.userId()));
    }

    private Optional<ResetToken> findOpen(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        return jdbc.sql("""
                SELECT id, user_id, pending_totp_secret FROM mfa_reset_tokens
                WHERE token_hash = :hash AND used_at IS NULL AND expires_at > now()
                FOR UPDATE
                """)
            .param("hash", Tokens.sha256Hex(token)).query(MfaResetService::map).optional();
    }

    private static String resetOwner(UUID resetId) {
        return "mfa-reset:" + resetId;
    }

    private static ResetToken map(ResultSet rs, int row) throws SQLException {
        return new ResetToken(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class),
            rs.getString("pending_totp_secret"));
    }

    private record ResetToken(UUID id, UUID userId, String pendingSecret) {
    }

    static final class InvalidMfaResetException extends ResponseStatusException {

        @Serial
        private static final long serialVersionUID = 1L;

        InvalidMfaResetException() {
            super(HttpStatus.BAD_REQUEST, "This reset link is invalid, expired or already used");
        }
    }
}
