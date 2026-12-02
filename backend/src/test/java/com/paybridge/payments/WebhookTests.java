package com.paybridge.payments;

import static com.paybridge.payments.PaymentFlowTests.payment;
import static com.paybridge.support.StripeEvents.CONNECT_SECRET;
import static com.paybridge.support.StripeEvents.PLATFORM_SECRET;
import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import com.paybridge.TestcontainersConfiguration;
import com.paybridge.identity.InvitationService;
import com.paybridge.platform.Role;
import com.paybridge.support.Accounts;
import com.paybridge.support.Accounts.TestUser;
import com.paybridge.support.ApiClient;
import com.paybridge.support.MutableClock;
import com.paybridge.support.RecordingNotifier;
import com.paybridge.support.StripeEvents;
import com.paybridge.support.TestSupportConfiguration;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** Webhook authenticity (SR-10), idempotency and ordering (SR-11), payment integrity (SR-09) and payout changes (F7). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
@ExtendWith(OutputCaptureExtension.class)
class WebhookTests {

    private static final String PLATFORM = "/api/webhooks/stripe";
    private static final String CONNECT = "/api/webhooks/stripe/connect";
    private static final String JSON = "application/json; charset=utf-8";

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private InvitationService invitations;

    @Autowired
    private RecordingNotifier notifier;

    @Autowired
    private MutableClock clock;

    private Accounts accounts;
    private UUID merchant;
    private ApiClient operator;
    private UUID paymentId;
    private String sessionId;

    @BeforeEach
    void setUp() {
        accounts = new Accounts(port, invitations, notifier, clock);
        merchant = Accounts.connectedMerchant();
        operator = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, merchant));
        paymentId = UUID.fromString(JsonPath.read(operator.post("/api/payments", payment(1999, "EUR", "Order")).body(), "$.id"));
        sessionId = TestcontainersConfiguration.ownerJdbc()
            .sql("SELECT stripe_checkout_session_id FROM payments WHERE id = :id").param("id", paymentId)
            .query(String.class).single();
    }

    private String completed(String eventId) {
        return StripeEvents.checkoutSession(eventId, "checkout.session.completed", sessionId, 1999, "eur", "paid", merchant, paymentId);
    }

    private HttpResponse<String> deliver(String path, String payload, String signature) {
        return accounts.client().postRaw(path, payload, JSON, signature == null ? Map.of() : Map.of("Stripe-Signature", signature));
    }

    private HttpResponse<String> deliver(String payload) {
        return deliver(PLATFORM, payload, StripeEvents.signatureNow(payload, PLATFORM_SECRET));
    }

    private String status() {
        return JsonPath.read(operator.get("/api/payments/" + paymentId).body(), "$.status");
    }

    private static long recordedEvents(String eventId) {
        return TestcontainersConfiguration.ownerJdbc().sql("SELECT count(*) FROM webhook_events WHERE event_id = :id")
            .param("id", eventId).query(Long.class).single();
    }

    @Test
    void aSignedCompletedEventMarksThePaymentPaid() {
        assertThat(deliver(completed(StripeEvents.newEventId())).statusCode()).isEqualTo(200);
        assertThat(status()).isEqualTo("PAID");
        assertThat(operator.get("/api/payments/" + paymentId).body()).contains("\"checkoutUrl\":null");
    }

    @Test
    void anyProblemWithTheSignatureIsRejectedBeforeAnythingHappens() {
        String payload = completed(StripeEvents.newEventId());
        long now = Instant.now().getEpochSecond();

        assertThat(deliver(PLATFORM, payload, StripeEvents.signature(payload, "wrong-secret-wrong-secret", now)).statusCode())
            .as("wrong secret").isEqualTo(400);
        assertThat(deliver(PLATFORM, payload.replace("1999", "1"), StripeEvents.signature(payload, PLATFORM_SECRET, now))
            .statusCode()).as("modified body").isEqualTo(400);
        assertThat(deliver(PLATFORM, payload, StripeEvents.signature(payload, PLATFORM_SECRET, now - 301)).statusCode())
            .as("older than 300 seconds").isEqualTo(400);
        assertThat(deliver(PLATFORM, payload, null).statusCode()).as("no signature").isEqualTo(400);
        assertThat(deliver(PLATFORM, "{not json", StripeEvents.signature("{not json", "wrong-secret-wrong-secret", now))
            .statusCode()).as("malformed and unsigned: refused by the signature check").isEqualTo(400);
        assertThat(deliver(CONNECT, payload, StripeEvents.signature(payload, PLATFORM_SECRET, now)).statusCode())
            .as("each endpoint has its own secret").isEqualTo(400);
        assertThat(status()).isEqualTo("OPEN");
    }

    @Test
    void onlyJsonUpTo256KbIsAccepted() {
        String payload = completed(StripeEvents.newEventId());
        String signature = StripeEvents.signatureNow(payload, PLATFORM_SECRET);
        assertThat(accounts.client().postRaw(PLATFORM, payload, "text/plain", Map.of("Stripe-Signature", signature))
            .statusCode()).isEqualTo(415);
        String huge = "{\"pad\":\"" + "x".repeat(300 * 1024) + "\"}";
        assertThat(deliver(PLATFORM, huge, StripeEvents.signatureNow(huge, PLATFORM_SECRET)).statusCode()).isEqualTo(413);
        assertThat(status()).isEqualTo("OPEN");
    }

    @Test
    void aMismatchedAmountLeavesThePaymentUnpaidAndRaisesASecurityEvent(CapturedOutput output) {
        String payload = StripeEvents.checkoutSession(StripeEvents.newEventId(), "checkout.session.completed", sessionId,
            100, "eur", "paid", merchant, paymentId);
        assertThat(deliver(payload).statusCode()).isEqualTo(200);
        assertThat(status()).isEqualTo("OPEN");
        assertThat(output.getOut()).contains("payment_amount_mismatch");

        String wrongCurrency = StripeEvents.checkoutSession(StripeEvents.newEventId(), "checkout.session.completed", sessionId,
            1999, "usd", "paid", merchant, paymentId);
        assertThat(deliver(wrongCurrency).statusCode()).isEqualTo(200);
        assertThat(status()).isEqualTo("OPEN");
    }

    @Test
    void theSameEventDeliveredFiveTimesTakesEffectOnce() {
        String eventId = StripeEvents.newEventId();
        String payload = completed(eventId);
        for (int i = 0; i < 5; i++) {
            assertThat(deliver(payload).statusCode()).isEqualTo(200);
        }
        assertThat(status()).isEqualTo("PAID");
        assertThat(recordedEvents(eventId)).isEqualTo(1);
    }

    @Test
    void concurrentDeliveriesOfOneEventTakeEffectOnce() throws Exception {
        String eventId = StripeEvents.newEventId();
        String payload = completed(eventId);
        CountDownLatch start = new CountDownLatch(1);
        List<CompletableFuture<Integer>> deliveries = java.util.stream.IntStream.range(0, 4)
            .mapToObj(i -> CompletableFuture.supplyAsync(() -> {
                try {
                    start.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return deliver(payload).statusCode();
            }))
            .toList();
        start.countDown();
        for (CompletableFuture<Integer> delivery : deliveries) {
            assertThat(delivery.get()).isEqualTo(200);
        }
        assertThat(status()).isEqualTo("PAID");
        assertThat(recordedEvents(eventId)).isEqualTo(1);
    }

    @Test
    void lateEventsNeverMoveAPaymentBackwards() {
        deliver(completed(StripeEvents.newEventId()));
        String expired = StripeEvents.checkoutSession(StripeEvents.newEventId(), "checkout.session.expired", sessionId,
            1999, "eur", "unpaid", merchant, paymentId);
        assertThat(deliver(expired).statusCode()).isEqualTo(200);
        assertThat(status()).isEqualTo("PAID");
    }

    @Test
    void anEventCanOnlyTouchThePaymentItWasCreatedFor() {
        UUID otherMerchant = Accounts.connectedMerchant();
        String forged = StripeEvents.checkoutSession(StripeEvents.newEventId(), "checkout.session.completed", sessionId,
            1999, "eur", "paid", otherMerchant, paymentId);
        assertThat(deliver(forged).statusCode()).isEqualTo(200);
        String wrongSession = StripeEvents.checkoutSession(StripeEvents.newEventId(), "checkout.session.completed",
            "cs_test_someone_else", 1999, "eur", "paid", merchant, paymentId);
        assertThat(deliver(wrongSession).statusCode()).isEqualTo(200);
        assertThat(status()).isEqualTo("OPEN");
    }

    @Test
    void aConnectAccountUpdateRecordsOnlyTheLastFourDigitsAndAlertsOwners() {
        TestUser owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        String payload = StripeEvents.accountUpdated(StripeEvents.newEventId(), Accounts.stripeAccount(merchant), "6789");

        assertThat(deliver(CONNECT, payload, StripeEvents.signatureNow(payload, CONNECT_SECRET)).statusCode()).isEqualTo(200);

        ApiClient ownerClient = accounts.login(owner);
        assertThat(JsonPath.<String>read(ownerClient.get("/api/merchant").body(), "$.payoutLast4")).isEqualTo("6789");
        assertThat(ownerClient.get("/api/audit").body()).contains("payout_details_changed").contains("6789");
        assertThat(notifier.received(owner.email(), "Payout bank account changed")).isTrue();
    }

    @Test
    void startingAPayoutChangeNeedsStepUpAndAlertsEveryOwner() {
        TestUser owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        TestUser coOwner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        ApiClient ownerClient = accounts.login(owner);

        assertThat(ownerClient.post("/api/merchant/payout-link", "{}").statusCode()).isEqualTo(401);
        accounts.stepUp(ownerClient, owner);
        HttpResponse<String> link = ownerClient.post("/api/merchant/payout-link", "{}");
        assertThat(link.statusCode()).isEqualTo(200);
        assertThat(JsonPath.<String>read(link.body(), "$.url")).startsWith("https://connect.stripe.test/");
        assertThat(notifier.received(coOwner.email(), "Payout details change started")).isTrue();
        assertThat(ownerClient.get("/api/audit").body()).contains("payout_change_started");
    }
}
