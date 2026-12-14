package com.paybridge.payments;

import com.paybridge.merchants.MerchantService;
import com.paybridge.platform.SecurityEvents;
import com.paybridge.platform.TenantContext;
import com.stripe.exception.EventDataObjectDeserializationException;
import com.stripe.model.Account;
import com.stripe.model.BankAccount;
import com.stripe.model.Event;
import com.stripe.model.ExternalAccount;
import com.stripe.model.Refund;
import com.stripe.model.StripeObject;
import com.stripe.model.checkout.Session;
import java.sql.Types;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Applies verified Stripe events (F5).
 *
 * <p>Tenant (SR-06): Connect events name the connected account, which maps to exactly one merchant.
 * Checkout events carry the merchant and payment ids PayBridge itself put in the session's metadata;
 * the payment is then looked up under that tenant's row-level security and must also match the
 * session id, so an event can only ever touch the payment it was created for.
 *
 * <p>Idempotency and order (SR-11): the event id is inserted under a unique key in the same transaction
 * as its effect. A redelivery, even a concurrent one, finds the id taken and changes nothing. State
 * changes only move forward ({@link PaymentStatus#canMoveTo}).
 */
@Service
class WebhookProcessor {

    enum Source { PLATFORM, CONNECT }

    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final MerchantService merchants;
    private final RefundService refunds;
    private final SecurityEvents events;

    WebhookProcessor(JdbcClient jdbc, PlatformTransactionManager transactionManager, MerchantService merchants,
                     RefundService refunds, SecurityEvents events) {
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(transactionManager);
        this.merchants = merchants;
        this.refunds = refunds;
        this.events = events;
    }

    void process(Event event, Source source) {
        switch (source == Source.CONNECT ? "connect:" + event.getType() : event.getType()) {
            case "checkout.session.completed", "checkout.session.async_payment_succeeded" -> checkout(event, PaymentStatus.PAID);
            case "checkout.session.expired" -> checkout(event, PaymentStatus.EXPIRED);
            case "refund.created", "refund.updated" -> refundUpdated(event);
            case "connect:account.updated" -> accountUpdated(event);
            default -> events.success("webhook_ignored", Map.of("type", event.getType(), "event", event.getId()));
        }
    }

    private void checkout(Event event, PaymentStatus target) {
        Optional<Session> session = object(event, Session.class);
        Map<String, String> metadata = session.map(Session::getMetadata).orElse(Map.of());
        Optional<UUID> merchant = uuid(metadata.get("merchant_id"));
        Optional<UUID> payment = uuid(metadata.get("payment_id"));
        if (session.isEmpty() || merchant.isEmpty() || payment.isEmpty()) {
            events.failure("webhook_unattributed", Map.of("type", event.getType(), "event", event.getId()));
            return;
        }
        inTenant(merchant.get(), event, () -> applyCheckout(session.get(), payment.get(), target));
    }

    private String applyCheckout(Session session, UUID paymentId, PaymentStatus target) {
        Optional<Row> found = jdbc.sql("""
                SELECT amount, currency, status, stripe_checkout_session_id FROM payments WHERE id = :id FOR UPDATE
                """)
            .param("id", paymentId)
            .query((rs, row) -> new Row(rs.getLong("amount"), rs.getString("currency"),
                PaymentStatus.valueOf(rs.getString("status")), rs.getString("stripe_checkout_session_id")))
            .optional();
        if (found.isEmpty() || !Objects.equals(found.get().sessionId(), session.getId())) {
            events.failure("webhook_unmatched", Map.of("payment", paymentId, "session", session.getId()));
            return "unmatched";
        }
        Row payment = found.get();
        if (target == PaymentStatus.PAID) {
            // SR-09: paid only when Stripe confirms exactly the amount and currency PayBridge set.
            if (!Objects.equals(session.getAmountTotal(), payment.amount())
                    || !payment.currency().equalsIgnoreCase(String.valueOf(session.getCurrency()))) {
                events.failure("payment_amount_mismatch", Map.of("payment", paymentId, "expected", payment.amount(),
                    "received", String.valueOf(session.getAmountTotal())));
                return "amount_mismatch";
            }
            if (!"paid".equals(session.getPaymentStatus())) {
                return "awaiting_payment";
            }
        }
        if (!payment.status().canMoveTo(target)) {
            events.success("webhook_stale", Map.of("payment", paymentId, "status", payment.status(), "event_target", target));
            return "stale";
        }
        jdbc.sql("""
                UPDATE payments SET status = :status,
                    stripe_payment_intent_id = coalesce(:intent, stripe_payment_intent_id),
                    paid_at = CASE WHEN :status = 'PAID' THEN now() ELSE paid_at END
                WHERE id = :id
                """)
            .param("status", target.name()).param("intent", session.getPaymentIntent(), Types.VARCHAR)
            .param("id", paymentId)
            .update();
        events.success("payment_" + target.name().toLowerCase(Locale.ROOT), Map.of("payment", paymentId));
        return "applied";
    }

    private void refundUpdated(Event event) {
        Optional<Refund> refund = object(event, Refund.class);
        Map<String, String> metadata = refund.map(Refund::getMetadata).orElse(Map.of());
        Optional<UUID> merchant = uuid(metadata.get("merchant_id"));
        Optional<UUID> refundId = uuid(metadata.get("refund_id"));
        if (refund.isEmpty() || merchant.isEmpty() || refundId.isEmpty()) {
            events.failure("webhook_unattributed", Map.of("type", event.getType(), "event", event.getId()));
            return;
        }
        inTenant(merchant.get(), event, () -> refunds.applyStripeStatus(refundId.get(), refund.get().getStatus()));
    }

    private void accountUpdated(Event event) {
        String accountId = event.getAccount();
        Optional<UUID> merchant = accountId == null ? Optional.empty()
            : Optional.ofNullable(jdbc.sql("SELECT merchant_for_stripe_account(:account)").param("account", accountId)
                .query(UUID.class).list().get(0));
        Optional<Account> account = object(event, Account.class);
        if (merchant.isEmpty() || account.isEmpty()) {
            events.failure("webhook_unattributed", Map.of("type", event.getType(), "event", event.getId()));
            return;
        }
        inTenant(merchant.get(), event, () -> {
            merchants.applyPayoutAccount(payoutLast4(account.get()));
            return "applied";
        });
    }

    /** The default bank account's last four digits; PayBridge stores nothing more (F7). */
    private static String payoutLast4(Account account) {
        if (account.getExternalAccounts() == null || account.getExternalAccounts().getData() == null) {
            return null;
        }
        List<ExternalAccount> external = account.getExternalAccounts().getData();
        return external.stream().filter(BankAccount.class::isInstance).map(BankAccount.class::cast)
            .sorted((a, b) -> Boolean.compare(Boolean.TRUE.equals(b.getDefaultForCurrency()), Boolean.TRUE.equals(a.getDefaultForCurrency())))
            .map(BankAccount::getLast4).filter(Objects::nonNull).findFirst().orElse(null);
    }

    /**
     * Runs the effect as the merchant's tenant, in one transaction with the event's idempotency record.
     * An event id already present means the event was applied before: nothing runs.
     */
    private void inTenant(UUID merchantId, Event event, Supplier<String> effect) {
        TenantContext.runAs(merchantId, () -> transactions.execute(status -> {
            int inserted = jdbc.sql("""
                    INSERT INTO webhook_events (event_id, type, merchant_id, outcome) VALUES (:id, :type, :merchant, 'pending')
                    ON CONFLICT (event_id) DO NOTHING
                    """)
                .param("id", event.getId()).param("type", event.getType()).param("merchant", merchantId).update();
            if (inserted == 0) {
                events.success("webhook_duplicate", Map.of("event", event.getId()));
                return null;
            }
            String outcome = effect.get();
            jdbc.sql("UPDATE webhook_events SET outcome = :outcome WHERE event_id = :id")
                .param("outcome", outcome).param("id", event.getId()).update();
            return outcome;
        }));
    }

    private <T extends StripeObject> Optional<T> object(Event event, Class<T> type) {
        try {
            StripeObject object = event.getDataObjectDeserializer().deserializeUnsafe();
            return type.isInstance(object) ? Optional.of(type.cast(object)) : Optional.empty();
        } catch (EventDataObjectDeserializationException e) {
            return Optional.empty();
        }
    }

    private static Optional<UUID> uuid(String value) {
        try {
            return value == null ? Optional.empty() : Optional.of(UUID.fromString(value));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private record Row(long amount, String currency, PaymentStatus status, String sessionId) {
    }
}
