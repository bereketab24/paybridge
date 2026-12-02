package com.paybridge.payments;

import com.paybridge.merchants.MerchantService;
import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.NotFoundException;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.stripe.StripeGateway;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Payment creation and views (F4, F8). Amount and currency come only from the authenticated merchant
 * user or API client and are validated here; the customer only ever sees Stripe's hosted page, so no
 * customer-facing endpoint accepts an amount (SR-09). All queries run under row-level security.
 */
@Service
public class PaymentService {

    static final long MAX_AMOUNT = 1_000_000;
    /** Stripe's minimum charge per currency, in minor units (SR-09). */
    static final Map<String, Long> MINIMUMS = Map.of("eur", 50L, "usd", 50L, "pln", 200L);
    static final int PAGE_SIZE = 50;

    private static final String COLUMNS = """
        id, amount, currency, description, status, refunded_amount, stripe_payment_intent_id, checkout_url,
        created_by, created_at, paid_at""";

    private final JdbcClient jdbc;
    private final MerchantService merchants;
    private final StripeGateway stripe;
    private final SecurityEvents events;
    private final String publicUrl;

    PaymentService(JdbcClient jdbc, MerchantService merchants, StripeGateway stripe, SecurityEvents events,
                   @Value("${paybridge.public-url}") String publicUrl) {
        this.jdbc = jdbc;
        this.merchants = merchants;
        this.stripe = stripe;
        this.events = events;
        this.publicUrl = publicUrl;
    }

    @PreAuthorize("@access.has('CREATE_PAYMENT')")
    @Transactional
    public Payment create(long amount, String currency, String description) {
        String code = currency.toLowerCase(Locale.ROOT);
        Long minimum = MINIMUMS.get(code);
        if (minimum == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Currency must be PLN, EUR or USD");
        }
        if (amount < minimum || amount > MAX_AMOUNT) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                "Amount must be between " + minimum + " and " + MAX_AMOUNT + " minor units for " + code.toUpperCase(Locale.ROOT));
        }
        PayBridgePrincipal caller = CurrentPrincipal.require();
        String account = merchants.connectedAccount().orElseThrow(() ->
            new ResponseStatusException(HttpStatus.CONFLICT, "This merchant has no connected Stripe account yet"));
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO payments (id, merchant_id, amount, currency, description, status, created_by)
                VALUES (:id, :merchant, :amount, :currency, :description, 'OPEN', :createdBy)
                """)
            .param("id", id).param("merchant", caller.merchantId()).param("amount", amount).param("currency", code)
            .param("description", description).param("createdBy", caller.role() + ":" + caller.label())
            .update();
        StripeGateway.CheckoutSession session = stripe.createCheckoutSession(new StripeGateway.CheckoutRequest(
            id, caller.merchantId(), account, amount, code, description,
            publicUrl + "/checkout/complete?payment=" + id, publicUrl + "/checkout/cancelled?payment=" + id));
        jdbc.sql("UPDATE payments SET stripe_checkout_session_id = :session, checkout_url = :url WHERE id = :id")
            .param("session", session.id()).param("url", session.url()).param("id", id).update();
        events.success("payment_created", Map.of("payment", id, "amount", amount, "currency", code));
        return get(id);
    }

    @PreAuthorize("@access.has('VIEW_TRANSACTIONS')")
    @Transactional(readOnly = true)
    public List<Payment> list(PaymentStatus status) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM payments WHERE (CAST(:status AS text) IS NULL OR status = :status)"
                + " ORDER BY created_at DESC LIMIT :limit")
            .param("status", status == null ? null : status.name(), Types.VARCHAR)
            .param("limit", PAGE_SIZE)
            .query(PaymentService::map).list();
    }

    @PreAuthorize("@access.has('VIEW_TRANSACTIONS')")
    @Transactional(readOnly = true)
    public Payment get(UUID id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM payments WHERE id = :id").param("id", id)
            .query(PaymentService::map).optional()
            .orElseThrow(() -> {
                // Another tenant's payment and a missing one look the same (SR-06).
                events.failure("object_not_found", Map.of("type", "payment", "id", id));
                return new NotFoundException();
            });
    }

    /** Up to 10,000 most recent payments for export (F8). */
    @PreAuthorize("@access.has('EXPORT_TRANSACTIONS')")
    @Transactional(readOnly = true)
    public List<Payment> exportRows() {
        events.success("transactions_exported", Map.of());
        return jdbc.sql("SELECT " + COLUMNS + " FROM payments ORDER BY created_at DESC LIMIT 10000")
            .query(PaymentService::map).list();
    }

    static Payment map(ResultSet rs, int row) throws SQLException {
        String status = rs.getString("status");
        return new Payment(rs.getObject("id", UUID.class), rs.getLong("amount"), rs.getString("currency"),
            rs.getString("description"), PaymentStatus.valueOf(status), rs.getLong("refunded_amount"),
            "OPEN".equals(status) ? rs.getString("checkout_url") : null, rs.getString("created_by"),
            instant(rs, "created_at"), instant(rs, "paid_at"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    /** A payment as merchants see it. Amounts are in minor units; the checkout link is shown only while open. */
    public record Payment(UUID id, long amount, String currency, String description, PaymentStatus status,
                          long refundedAmount, String checkoutUrl, String createdBy, Instant createdAt, Instant paidAt) {
    }
}
