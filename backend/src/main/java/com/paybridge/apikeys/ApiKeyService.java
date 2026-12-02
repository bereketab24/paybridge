package com.paybridge.apikeys;

import com.paybridge.audit.AuditLog;
import com.paybridge.platform.BearerAuthenticator;
import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.NotFoundException;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.Role;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.Tokens;
import java.security.SecureRandom;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Merchant API keys (F3, SR-12).
 *
 * <p>A key looks like {@code pb_test_k3x9q2mf_<43 characters>}: a fixed prefix, an 8-character public
 * identifier used to find the key, and 256 random bits. Only the SHA-256 hash of the whole key is
 * stored. A fast hash is right here, unlike for passwords: with 256 bits of entropy there is nothing to
 * guess, so a leaked hash cannot be reversed.
 */
@Service
class ApiKeyService implements BearerAuthenticator {

    static final String PREFIX = "pb_test_";
    private static final Pattern FORMAT = Pattern.compile("^pb_test_([a-z0-9]{8})_([A-Za-z0-9_-]{43})$");
    private static final String ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final SecurityEvents events;

    ApiKeyService(JdbcClient jdbc, AuditLog audit, SecurityEvents events) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.events = events;
    }

    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    @Transactional(readOnly = true)
    List<ApiKey> list() {
        return jdbc.sql("SELECT id, key_id, label, created_at, last_used_at, revoked_at FROM api_keys ORDER BY created_at DESC")
            .query(ApiKeyService::map).list();
    }

    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    @Transactional
    CreatedKey create(String label) {
        CreatedKey created = insert(label);
        audit.record("api_key_created", "api_key", created.id(), Map.of("keyId", created.keyId(), "label", label));
        return created;
    }

    /** Revokes the key and issues a replacement with the same label, in one transaction. */
    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    @Transactional
    CreatedKey rotate(UUID id) {
        ApiKey old = findActive(id);
        revokeRow(old.id());
        CreatedKey created = insert(old.label());
        audit.record("api_key_rotated", "api_key", created.id(), Map.of("replaced", old.keyId(), "keyId", created.keyId()));
        return created;
    }

    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    @Transactional
    void revoke(UUID id) {
        ApiKey key = findActive(id);
        revokeRow(key.id());
        audit.record("api_key_revoked", "api_key", key.id(), Map.of("keyId", key.keyId()));
    }

    /**
     * Runs before any tenant is known, so the key is found through a definer function by its public
     * identifier; the hash comparison is constant time.
     */
    @Override
    @Transactional
    public Optional<PayBridgePrincipal> authenticate(String credential) {
        Matcher matcher = FORMAT.matcher(credential);
        if (!matcher.matches()) {
            return Optional.empty();
        }
        String keyId = matcher.group(1);
        Optional<StoredKey> stored = jdbc.sql("SELECT id, merchant_id, secret_hash FROM api_key_lookup(:keyId)")
            .param("keyId", keyId)
            .query((rs, row) -> new StoredKey(rs.getObject("id", UUID.class), rs.getObject("merchant_id", UUID.class),
                rs.getString("secret_hash")))
            .optional();
        String presentedHash = Tokens.sha256Hex(credential);
        if (stored.isEmpty() || !Tokens.constantTimeEquals(stored.get().secretHash(), presentedHash)) {
            return Optional.empty();
        }
        jdbc.sql("SELECT api_key_mark_used(:id)").param("id", stored.get().id()).query((rs, row) -> 1).list();
        events.success("api_key_used", Map.of("keyId", keyId));
        return Optional.of(new PayBridgePrincipal(stored.get().id(), stored.get().merchantId(), Role.API_CLIENT,
            PREFIX + keyId));
    }

    private CreatedKey insert(String label) {
        PayBridgePrincipal owner = CurrentPrincipal.require();
        UUID id = UUID.randomUUID();
        String keyId = randomKeyId();
        String key = PREFIX + keyId + "_" + Tokens.newToken();
        jdbc.sql("""
                INSERT INTO api_keys (id, merchant_id, key_id, secret_hash, label, created_by)
                VALUES (:id, :merchant, :keyId, :hash, :label, :createdBy)
                """)
            .param("id", id).param("merchant", owner.merchantId()).param("keyId", keyId)
            .param("hash", Tokens.sha256Hex(key)).param("label", label).param("createdBy", owner.subjectId())
            .update();
        return new CreatedKey(id, keyId, PREFIX + keyId, label, key);
    }

    private ApiKey findActive(UUID id) {
        return jdbc.sql("SELECT id, key_id, label, created_at, last_used_at, revoked_at FROM api_keys"
                + " WHERE id = :id AND revoked_at IS NULL FOR UPDATE")
            .param("id", id).query(ApiKeyService::map).optional()
            .orElseThrow(() -> {
                events.failure("object_not_found", Map.of("type", "api_key", "id", id));
                return new NotFoundException();
            });
    }

    private void revokeRow(UUID id) {
        jdbc.sql("UPDATE api_keys SET revoked_at = now() WHERE id = :id").param("id", id).update();
    }

    private static String randomKeyId() {
        StringBuilder id = new StringBuilder(8);
        for (int i = 0; i < 8; i++) {
            id.append(ID_ALPHABET.charAt(RANDOM.nextInt(ID_ALPHABET.length())));
        }
        return id.toString();
    }

    private static ApiKey map(ResultSet rs, int row) throws SQLException {
        return new ApiKey(rs.getObject("id", UUID.class), rs.getString("key_id"), PREFIX + rs.getString("key_id"),
            rs.getString("label"), instant(rs, "created_at"), instant(rs, "last_used_at"), instant(rs, "revoked_at"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private record StoredKey(UUID id, UUID merchantId, String secretHash) {
    }

    /** A key as listed: identifiers only, never the secret or its hash. */
    record ApiKey(UUID id, String keyId, String prefix, String label, Instant createdAt, Instant lastUsedAt,
                  Instant revokedAt) {
    }

    /** Returned once, at creation or rotation. PayBridge cannot show the key again. */
    record CreatedKey(UUID id, String keyId, String prefix, String label, String key) {
    }
}
