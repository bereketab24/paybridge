package com.paybridge.merchants;

import com.paybridge.audit.AuditLog;
import com.paybridge.identity.InvitationService;
import com.paybridge.identity.UserAdministration;
import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.Masking;
import com.paybridge.platform.NotFoundException;
import com.paybridge.platform.Role;
import com.paybridge.platform.SecurityEvents;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Merchant onboarding and lifecycle (F1). Every query relies on row-level security: platform admins
 * see all merchants' metadata, merchant users see only their own row, and there is no tenant filter
 * in the SQL that a mistake could remove.
 */
@Service
public class MerchantService {

    private static final String COLUMNS = "id, name, status, refund_approval_threshold, stripe_account_id, payout_last4, created_at";

    private final JdbcClient jdbc;
    private final InvitationService invitations;
    private final UserAdministration users;
    private final AuditLog audit;
    private final SecurityEvents events;

    MerchantService(JdbcClient jdbc, InvitationService invitations, UserAdministration users, AuditLog audit,
                    SecurityEvents events) {
        this.jdbc = jdbc;
        this.invitations = invitations;
        this.users = users;
        this.audit = audit;
        this.events = events;
    }

    /** Creates the merchant and invites its first owner, in one transaction. */
    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @Transactional
    public Merchant onboard(String name, String ownerEmail) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO merchants (id, name) VALUES (:id, :name)").param("id", id).param("name", name).update();
        invitations.invite(ownerEmail, Role.MERCHANT_OWNER, id, CurrentPrincipal.require().subjectId());
        audit.record("merchant_onboarded", "merchant", id, Map.of("name", name, "owner", Masking.email(ownerEmail)));
        return find(id);
    }

    @PreAuthorize("@access.has('VIEW_MERCHANT_SUMMARIES')")
    @Transactional(readOnly = true)
    public List<Merchant> list() {
        return jdbc.sql("SELECT " + COLUMNS + " FROM merchants ORDER BY created_at").query(MerchantService::map).list();
    }

    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @Transactional
    public void suspend(UUID id) {
        setStatus(id, "SUSPENDED");
        // Logins and API keys of a suspended merchant are refused; sessions already open end now.
        users.endSessionsOfMerchant(id);
    }

    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @Transactional
    public void reactivate(UUID id) {
        setStatus(id, "ACTIVE");
    }

    /** The caller's own merchant. Row-level security returns exactly one row: theirs. */
    @PreAuthorize("@access.has('VIEW_OWN_MERCHANT')")
    @Transactional(readOnly = true)
    public Merchant own() {
        return jdbc.sql("SELECT " + COLUMNS + " FROM merchants").query(MerchantService::map).single();
    }

    /** For admin actions on one merchant: 404 unless it exists. */
    @Transactional(readOnly = true)
    public Merchant find(UUID id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM merchants WHERE id = :id").param("id", id)
            .query(MerchantService::map).optional()
            .orElseThrow(() -> {
                events.failure("object_not_found", Map.of("type", "merchant", "id", id));
                return new NotFoundException();
            });
    }

    private void setStatus(UUID id, String status) {
        Merchant merchant = find(id);
        if (merchant.status().equals(status)) {
            return;
        }
        jdbc.sql("UPDATE merchants SET status = :status WHERE id = :id").param("id", id).param("status", status).update();
        audit.record("merchant_" + status.toLowerCase(java.util.Locale.ROOT), "merchant", id, Map.of("from", merchant.status()));
    }

    private static Merchant map(ResultSet rs, int row) throws SQLException {
        return new Merchant(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("status"),
            rs.getLong("refund_approval_threshold"), rs.getString("stripe_account_id") != null,
            rs.getString("payout_last4"), rs.getObject("created_at", OffsetDateTime.class).toInstant());
    }

    /** Merchant metadata. The Stripe account id itself is never returned, only whether one is connected. */
    public record Merchant(UUID id, String name, String status, long refundApprovalThreshold, boolean stripeConnected,
                           String payoutLast4, Instant createdAt) {
    }
}
