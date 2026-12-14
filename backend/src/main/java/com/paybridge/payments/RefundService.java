package com.paybridge.payments;

import com.paybridge.audit.AuditLog;
import com.paybridge.identity.UserAdministration;
import com.paybridge.merchants.MerchantService;
import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.NotFoundException;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.Role;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.stripe.StripeGateway;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Refunds (F6).
 *
 * <p>SR-08: every refund decision locks the payment row ({@code SELECT ... FOR UPDATE}) and checks the
 * {@link RefundLedger} in the same transaction, so concurrent requests queue and can never refund more
 * than was paid. Each request carries an idempotency key; a repeated key returns the first result.
 * PayBridge's refund id is Stripe's idempotency key, so a retried Stripe call never refunds twice.
 *
 * <p>SR-07: refunds above the merchant's threshold wait for an owner other than the requester, and the
 * merchant must have at least two active owners for that to be possible. Platform admins have no
 * refund permission at all. The rules live here, not in the dashboard.
 */
@Service
public class RefundService {

    private static final String COLUMNS = """
        id, payment_id, amount, status, requested_by, requested_by_label, decided_by, stripe_refund_id,
        created_at, decided_at""";
    private static final String COMMITTED_STATUSES = "('PENDING_APPROVAL', 'PROCESSING', 'SUCCEEDED')";

    private final JdbcClient jdbc;
    private final MerchantService merchants;
    private final UserAdministration users;
    private final StripeGateway stripe;
    private final AuditLog audit;
    private final SecurityEvents events;

    RefundService(JdbcClient jdbc, MerchantService merchants, UserAdministration users, StripeGateway stripe,
                  AuditLog audit, SecurityEvents events) {
        this.jdbc = jdbc;
        this.merchants = merchants;
        this.users = users;
        this.stripe = stripe;
        this.audit = audit;
        this.events = events;
    }

    /** @return the refund and whether it was created now (false: an earlier request with this key) */
    @PreAuthorize("@access.has('REQUEST_REFUND')")
    @Transactional
    public Requested request(UUID paymentId, long amount, String idempotencyKey) {
        PayBridgePrincipal caller = CurrentPrincipal.require();
        Optional<Refund> earlier = byIdempotencyKey(idempotencyKey);
        if (earlier.isPresent()) {
            return replay(paymentId, amount, idempotencyKey, earlier.get());
        }
        LockedPayment payment = lockPayment(paymentId);
        // A concurrent request with the same key held the lock first: answer with its refund.
        Optional<Refund> raced = byIdempotencyKey(idempotencyKey);
        if (raced.isPresent()) {
            return replay(paymentId, amount, idempotencyKey, raced.get());
        }
        requireRefundable(payment, amount);
        boolean needsApproval = amount > merchants.own().refundApprovalThreshold();
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO refunds (id, merchant_id, payment_id, amount, status, idempotency_key, requested_by, requested_by_label)
                VALUES (:id, :merchant, :payment, :amount, :status, :key, :requestedBy, :label)
                """)
            .param("id", id).param("merchant", caller.merchantId()).param("payment", paymentId).param("amount", amount)
            .param("status", needsApproval ? "PENDING_APPROVAL" : "PROCESSING").param("key", idempotencyKey)
            .param("requestedBy", caller.subjectId()).param("label", caller.role() + ":" + caller.label())
            .update();
        audit.record("refund_requested", "refund", id, Map.of("payment", paymentId, "amount", amount,
            "currency", payment.currency(), "needsApproval", needsApproval));
        if (!needsApproval) {
            execute(id, payment, amount);
        }
        return new Requested(find(id), true);
    }

    /** A repeated Idempotency-Key: the first result, or 409 if the key was used for a different refund. */
    private static Requested replay(UUID paymentId, long amount, String idempotencyKey, Refund earlier) {
        if (!earlier.paymentId().equals(paymentId) || earlier.amount() != amount) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                "Idempotency-Key " + idempotencyKey + " was already used for a different refund");
        }
        return new Requested(earlier, false);
    }

    /**
     * Second owner's approval of an above-threshold refund. A self-approval attempt is refused with 403
     * and the attempt itself is audited, so the transaction commits on that denial.
     */
    @PreAuthorize("@access.has('APPROVE_REFUND')")
    @Transactional(noRollbackFor = AccessDeniedException.class)
    public Refund approve(UUID refundId) {
        PayBridgePrincipal approver = CurrentPrincipal.require();
        Refund pending = find(refundId);
        LockedPayment payment = lockPayment(pending.paymentId());
        Refund refund = lockRefund(refundId);
        if (refund.requestedBy().equals(approver.subjectId())) {
            audit.record("refund_self_approval_denied", "refund", refundId, Map.of("amount", refund.amount()));
            events.failure("refund_self_approval_denied", Map.of("refund", refundId));
            throw new AccessDeniedException("A refund cannot be approved by its requester");
        }
        requirePending(refund);
        long activeOwners = users.usersOf(approver.merchantId(), EnumSet.of(Role.MERCHANT_OWNER)).stream()
            .filter(UserAdministration.UserSummary::active).count();
        if (activeOwners < 2) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                "Refunds above the approval threshold need a merchant with at least two owners");
        }
        jdbc.sql("UPDATE refunds SET status = 'PROCESSING', decided_by = :by, decided_at = now() WHERE id = :id")
            .param("by", approver.subjectId()).param("id", refundId).update();
        audit.record("refund_approved", "refund", refundId, Map.of("amount", refund.amount(), "requestedBy", refund.requestedByLabel()));
        execute(refundId, payment, refund.amount());
        return find(refundId);
    }

    @PreAuthorize("@access.has('APPROVE_REFUND')")
    @Transactional
    public Refund reject(UUID refundId) {
        PayBridgePrincipal owner = CurrentPrincipal.require();
        Refund refund = lockRefund(refundId);
        requirePending(refund);
        if (refund.requestedBy().equals(owner.subjectId())) {
            throw new AccessDeniedException("A refund cannot be decided by its requester");
        }
        jdbc.sql("UPDATE refunds SET status = 'REJECTED', decided_by = :by, decided_at = now() WHERE id = :id")
            .param("by", owner.subjectId()).param("id", refundId).update();
        audit.record("refund_rejected", "refund", refundId, Map.of("amount", refund.amount()));
        return find(refundId);
    }

    @PreAuthorize("@access.has('VIEW_TRANSACTIONS')")
    @Transactional(readOnly = true)
    public List<Refund> list() {
        return jdbc.sql("SELECT " + COLUMNS + " FROM refunds ORDER BY created_at DESC LIMIT 100")
            .query(RefundService::map).list();
    }

    /**
     * Applies a refund status from a verified Stripe event, inside the merchant's tenant transaction
     * that also records the event. Only moves forward: processing to succeeded or failed.
     */
    String applyStripeStatus(UUID refundId, String stripeStatus) {
        Optional<Refund> found = jdbc.sql("SELECT " + COLUMNS + " FROM refunds WHERE id = :id FOR UPDATE")
            .param("id", refundId).query(RefundService::map).optional();
        if (found.isEmpty()) {
            events.failure("webhook_unmatched", Map.of("refund", refundId));
            return "unmatched";
        }
        if (!"PROCESSING".equals(found.get().status())) {
            return "stale";
        }
        LockedPayment payment = lockPayment(found.get().paymentId());
        settle(refundId, payment, found.get().amount(), stripeStatus);
        return "applied";
    }

    /** Sends an approved or below-threshold refund to Stripe; the refund id is the idempotency key. */
    private void execute(UUID refundId, LockedPayment payment, long amount) {
        StripeGateway.RefundResult result = stripe.createRefund(
            new StripeGateway.RefundRequest(refundId, payment.merchantId(), payment.paymentIntentId(), amount));
        jdbc.sql("UPDATE refunds SET stripe_refund_id = :stripeId WHERE id = :id")
            .param("stripeId", result.id()).param("id", refundId).update();
        settle(refundId, payment, amount, result.status());
    }

    private void settle(UUID refundId, LockedPayment payment, long amount, String stripeStatus) {
        if ("succeeded".equals(stripeStatus)) {
            jdbc.sql("UPDATE refunds SET status = 'SUCCEEDED' WHERE id = :id").param("id", refundId).update();
            long refunded = payment.refunded() + amount;
            jdbc.sql("UPDATE payments SET refunded_amount = :refunded, status = :status WHERE id = :id")
                .param("refunded", refunded)
                .param("status", refunded >= payment.amount() ? "REFUNDED" : "PARTIALLY_REFUNDED")
                .param("id", payment.id()).update();
            events.success("refund_succeeded", Map.of("refund", refundId, "amount", amount));
        } else if ("failed".equals(stripeStatus) || "canceled".equals(stripeStatus)) {
            jdbc.sql("UPDATE refunds SET status = 'FAILED' WHERE id = :id").param("id", refundId).update();
            events.failure("refund_failed", Map.of("refund", refundId));
        }
    }

    private LockedPayment lockPayment(UUID paymentId) {
        return jdbc.sql("""
                SELECT p.id, p.merchant_id, p.amount, p.currency, p.status, p.refunded_amount, p.stripe_payment_intent_id,
                       (SELECT coalesce(sum(r.amount), 0) FROM refunds r WHERE r.payment_id = p.id AND r.status IN %s) AS committed
                FROM payments p WHERE p.id = :id FOR UPDATE OF p
                """.formatted(COMMITTED_STATUSES))
            .param("id", paymentId)
            .query((rs, row) -> new LockedPayment(rs.getObject("id", UUID.class), rs.getObject("merchant_id", UUID.class),
                rs.getLong("amount"), rs.getString("currency"), PaymentStatus.valueOf(rs.getString("status")),
                rs.getLong("refunded_amount"), rs.getString("stripe_payment_intent_id"), rs.getLong("committed")))
            .optional()
            .orElseThrow(() -> {
                events.failure("object_not_found", Map.of("type", "payment", "id", paymentId));
                return new NotFoundException();
            });
    }

    private void requireRefundable(LockedPayment payment, long amount) {
        if (payment.status() != PaymentStatus.PAID && payment.status() != PaymentStatus.PARTIALLY_REFUNDED) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only paid payments can be refunded");
        }
        if (!RefundLedger.allows(payment.amount(), payment.committed(), amount)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                "Refunds would exceed the amount paid (" + (payment.amount() - payment.committed()) + " still refundable)");
        }
    }

    private static void requirePending(Refund refund) {
        if (!"PENDING_APPROVAL".equals(refund.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This refund is not waiting for approval");
        }
    }

    private Optional<Refund> byIdempotencyKey(String key) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM refunds WHERE idempotency_key = :key")
            .param("key", key).query(RefundService::map).optional();
    }

    private Refund lockRefund(UUID id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM refunds WHERE id = :id FOR UPDATE").param("id", id)
            .query(RefundService::map).optional().orElseThrow(() -> notFound(id));
    }

    private Refund find(UUID id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM refunds WHERE id = :id").param("id", id)
            .query(RefundService::map).optional().orElseThrow(() -> notFound(id));
    }

    private NotFoundException notFound(UUID id) {
        events.failure("object_not_found", Map.of("type", "refund", "id", id));
        return new NotFoundException();
    }

    private static Refund map(ResultSet rs, int row) throws SQLException {
        return new Refund(rs.getObject("id", UUID.class), rs.getObject("payment_id", UUID.class), rs.getLong("amount"),
            rs.getString("status"), rs.getObject("requested_by", UUID.class), rs.getString("requested_by_label"),
            rs.getObject("decided_by", UUID.class), rs.getString("stripe_refund_id") != null,
            instant(rs, "created_at"), instant(rs, "decided_at"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private record LockedPayment(UUID id, UUID merchantId, long amount, String currency, PaymentStatus status,
                                 long refunded, String paymentIntentId, long committed) {
    }

    public record Refund(UUID id, UUID paymentId, long amount, String status, UUID requestedBy, String requestedByLabel,
                         UUID decidedBy, boolean sentToStripe, Instant createdAt, Instant decidedAt) {
    }

    public record Requested(Refund refund, boolean created) {
    }
}
