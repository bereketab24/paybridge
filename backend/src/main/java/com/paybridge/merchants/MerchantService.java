package com.paybridge.merchants;

import com.paybridge.audit.AuditLog;
import com.paybridge.identity.InvitationService;
import com.paybridge.identity.UserAdministration;
import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.Masking;
import com.paybridge.platform.NotFoundException;
import com.paybridge.platform.Role;
import com.paybridge.platform.Notifier;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.TenantContext;
import com.paybridge.stripe.StripeGateway;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Locale;
import java.util.EnumSet;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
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
    private final StripeGateway stripe;
    private final Notifier notifier;
    private final String publicUrl;

    MerchantService(JdbcClient jdbc, InvitationService invitations, UserAdministration users, AuditLog audit,
                    SecurityEvents events, StripeGateway stripe, Notifier notifier,
                    @Value("${paybridge.public-url}") String publicUrl) {
        this.jdbc = jdbc;
        this.invitations = invitations;
        this.users = users;
        this.audit = audit;
        this.events = events;
        this.stripe = stripe;
        this.notifier = notifier;
        this.publicUrl = publicUrl;
    }

    /** Creates the merchant and invites its first owner, in one transaction. */
    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @Transactional
    public Merchant onboard(String name, String ownerEmail) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO merchants (id, name) VALUES (:id, :name)").param("id", id).param("name", name).update();
        // If Stripe refuses, the whole onboarding rolls back: no merchant exists without its account.
        String account = stripe.createConnectedAccount(id, name, ownerEmail);
        jdbc.sql("UPDATE merchants SET stripe_account_id = :account WHERE id = :id")
            .param("account", account).param("id", id).update();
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

    /** The caller's own connected Stripe account, for creating payments. Never returned to clients. */
    @Transactional(readOnly = true)
    public Optional<String> connectedAccount() {
        UUID merchantId = TenantContext.currentTenant().orElseThrow();
        return jdbc.sql("SELECT stripe_account_id FROM merchants WHERE id = :id AND stripe_account_id IS NOT NULL")
            .param("id", merchantId).query(String.class).optional();
    }

    /**
     * Starts a payout details change (F7). The controller has already required a fresh step-up (SR-13).
     * Every owner is told, and the owner continues on Stripe's hosted pages, so bank details never pass
     * through PayBridge.
     */
    @PreAuthorize("@access.has('CHANGE_PAYOUT')")
    @Transactional
    public String payoutSetupLink() {
        Merchant merchant = own();
        String account = connectedAccount().orElseThrow(NotFoundException::new);
        String url = stripe.payoutSetupLink(account, publicUrl + "/settings/payout");
        audit.record("payout_change_started", "merchant", merchant.id(), Map.of("currentLast4", lastFour(merchant.payoutLast4())));
        notifyOwners(merchant.id(), "Payout details change started",
            "An owner of " + merchant.name() + " started changing the payout bank account. If this was not expected, "
                + "contact the other owners and the platform team now.");
        return url;
    }

    /**
     * Applies the payout account Stripe reports in a verified Connect event (F7). Only the last four
     * digits are kept. A change is audited with old and new digits and every owner is notified (SR-13).
     * Runs as the merchant's tenant, set from the event's connected account id.
     */
    @Transactional
    public void applyPayoutAccount(String last4) {
        UUID merchantId = TenantContext.currentTenant().orElseThrow();
        Merchant merchant = jdbc.sql("SELECT " + COLUMNS + " FROM merchants WHERE id = :id FOR UPDATE")
            .param("id", merchantId).query(MerchantService::map).single();
        if (last4 == null || last4.equals(merchant.payoutLast4())) {
            return;
        }
        jdbc.sql("UPDATE merchants SET payout_last4 = :last4 WHERE id = :id").param("last4", last4).param("id", merchantId).update();
        audit.record("payout_details_changed", "merchant", merchantId,
            Map.of("fromLast4", lastFour(merchant.payoutLast4()), "toLast4", last4));
        notifyOwners(merchantId, "Payout bank account changed",
            "The payout bank account of " + merchant.name() + " changed from " + lastFour(merchant.payoutLast4())
                + " to ****" + last4 + ". If this was not expected, contact the platform team now.");
    }

    private void notifyOwners(UUID merchantId, String subject, String body) {
        users.usersOf(merchantId, EnumSet.of(Role.MERCHANT_OWNER)).stream()
            .filter(UserAdministration.UserSummary::active)
            .forEach(owner -> notifier.send(owner.email(), subject, body));
    }

    private static String lastFour(String last4) {
        return last4 == null ? "none" : "****" + last4;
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
        audit.record("merchant_" + status.toLowerCase(Locale.ROOT), "merchant", id, Map.of("from", merchant.status()));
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
