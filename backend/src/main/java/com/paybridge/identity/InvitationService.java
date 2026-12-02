package com.paybridge.identity;

import com.paybridge.platform.Masking;
import com.paybridge.platform.Notifier;
import com.paybridge.platform.Role;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.Tokens;
import java.io.Serial;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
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
 * Invitations are the only way an account is created (SR-02, threat model T06).
 *
 * <p>TOTP enrolment happens here, once, behind a single-use invitation token: the invitee chooses a
 * password, scans the authenticator secret, and proves it with a first code. Login never offers
 * enrolment, so a stolen password cannot register an attacker's device.
 */
@Service
public class InvitationService {

    static final int VALID_HOURS = 72;

    private final JdbcClient jdbc;
    private final UserRepository users;
    private final PasswordPolicy policy;
    private final PasswordHasher hasher;
    private final SecretCipher cipher;
    private final Notifier notifier;
    private final SecurityEvents events;
    private final Clock clock;
    private final String publicUrl;

    InvitationService(JdbcClient jdbc, UserRepository users, PasswordPolicy policy, PasswordHasher hasher,
                      SecretCipher cipher, Notifier notifier, SecurityEvents events, Clock clock,
                      @Value("${paybridge.public-url}") String publicUrl) {
        this.jdbc = jdbc;
        this.users = users;
        this.policy = policy;
        this.hasher = hasher;
        this.cipher = cipher;
        this.notifier = notifier;
        this.events = events;
        this.clock = clock;
        this.publicUrl = publicUrl;
    }

    /**
     * Creates an invitation and mails the link. The token travels in the URL fragment, which browsers
     * never send to servers, so it cannot appear in proxy or access logs.
     */
    @Transactional
    public void invite(String email, Role role, UUID merchantId, UUID invitedBy) {
        String token = Tokens.newToken();
        store(email, role, merchantId, invitedBy, token);
        notifier.send(email, "You have been invited to PayBridge",
            "Accept your invitation within " + VALID_HOURS + " hours:\n" + publicUrl + "/invite#token=" + token);
        events.success("invitation_created", Map.of("role", role, "invitee", Masking.email(email)));
    }

    /** Bootstrap only: the operator supplies the token, so nothing secret is generated or logged. */
    @Transactional
    void inviteWithToken(String email, Role role, UUID merchantId, String token) {
        jdbc.sql("DELETE FROM invitations WHERE token_hash = :hash AND consumed_at IS NULL AND expires_at <= now()")
            .param("hash", Tokens.sha256Hex(token)).update();
        store(email, role, merchantId, null, token);
        events.success("invitation_created", Map.of("role", role, "invitee", Masking.email(email), "bootstrap", true));
    }

    boolean hasOpenInvitation(String email) {
        return jdbc.sql("SELECT count(*) FROM invitations WHERE lower(email) = lower(:email)"
                + " AND consumed_at IS NULL AND expires_at > now()")
            .param("email", email).query(Long.class).single() > 0;
    }

    private void store(String email, Role role, UUID merchantId, UUID invitedBy, String token) {
        if (users.emailExists(email)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A user with this email already exists");
        }
        jdbc.sql("""
                INSERT INTO invitations (id, token_hash, email, role, merchant_id, invited_by, expires_at)
                VALUES (:id, :hash, :email, :role, :merchantId, :invitedBy, now() + make_interval(hours => :hours))
                """)
            .param("id", UUID.randomUUID()).param("hash", Tokens.sha256Hex(token)).param("email", email)
            .param("role", role.name()).param("merchantId", merchantId, Types.OTHER).param("invitedBy", invitedBy, Types.OTHER)
            .param("hours", VALID_HOURS)
            .update();
    }

    /** Step 1: sets the password and issues the authenticator secret. Repeatable until confirmed. */
    @Transactional
    public Enrolment accept(String token, String password) {
        Invitation invitation = findOpen(token).orElseThrow(InvalidInvitationException::new);
        policy.validate(password);
        String secret = Totp.newSecret();
        jdbc.sql("UPDATE invitations SET pending_password_hash = :hash, pending_totp_secret = :secret WHERE id = :id")
            .param("hash", hasher.hash(password))
            .param("secret", cipher.encrypt(secret, invitationOwner(invitation.id())))
            .param("id", invitation.id())
            .update();
        return new Enrolment(Totp.otpauthUri(secret, invitation.email()), secret);
    }

    /** Step 2: a valid first code proves the authenticator works; only then does the account exist. */
    @Transactional
    public void confirm(String token, String code) {
        Invitation invitation = findOpen(token).orElseThrow(InvalidInvitationException::new);
        if (invitation.pendingPasswordHash() == null || invitation.pendingTotpSecret() == null) {
            throw new InvalidInvitationException();
        }
        String secret = cipher.decrypt(invitation.pendingTotpSecret(), invitationOwner(invitation.id()));
        long step = Totp.verify(secret, code, clock.instant().getEpochSecond(), 0);
        if (step < 0) {
            events.failure("mfa_enrolment", Map.of("invitee", Masking.email(invitation.email())));
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The authenticator code is not valid");
        }
        if (users.emailExists(invitation.email())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A user with this email already exists");
        }
        UUID userId = UUID.randomUUID();
        users.insert(userId, invitation.email(), invitation.pendingPasswordHash(),
            cipher.encrypt(secret, LoginService.totpOwner(userId)), step, invitation.role(), invitation.merchantId());
        jdbc.sql("UPDATE invitations SET consumed_at = now(), pending_password_hash = NULL, pending_totp_secret = NULL WHERE id = :id")
            .param("id", invitation.id()).update();
        events.success("mfa_enrolment", Map.of("user", userId, "role", invitation.role()));
    }

    private Optional<Invitation> findOpen(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        return jdbc.sql("""
                SELECT id, email, role, merchant_id, pending_password_hash, pending_totp_secret
                FROM invitations
                WHERE token_hash = :hash AND consumed_at IS NULL AND expires_at > now()
                FOR UPDATE
                """)
            .param("hash", Tokens.sha256Hex(token))
            .query(InvitationService::map)
            .optional();
    }

    private static String invitationOwner(UUID invitationId) {
        return "invitation:" + invitationId;
    }

    private static Invitation map(ResultSet rs, int row) throws SQLException {
        return new Invitation(rs.getObject("id", UUID.class), rs.getString("email"), Role.valueOf(rs.getString("role")),
            rs.getObject("merchant_id", UUID.class), rs.getString("pending_password_hash"),
            rs.getString("pending_totp_secret"));
    }

    private record Invitation(UUID id, String email, Role role, UUID merchantId, String pendingPasswordHash,
                              String pendingTotpSecret) {
    }

    /** The authenticator secret, shown once as a QR code (otpauth URI) and as text for manual entry. */
    public record Enrolment(String otpauthUri, String secret) {
    }

    static final class InvalidInvitationException extends ResponseStatusException {

        @Serial
        private static final long serialVersionUID = 1L;

        InvalidInvitationException() {
            super(HttpStatus.BAD_REQUEST, "This invitation is invalid, expired or already used");
        }
    }
}
