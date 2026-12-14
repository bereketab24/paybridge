package com.paybridge.payments;

import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import com.paybridge.TestcontainersConfiguration;
import com.paybridge.identity.InvitationService;
import com.paybridge.platform.Role;
import com.paybridge.support.Accounts;
import com.paybridge.support.Accounts.TestUser;
import com.paybridge.support.ApiClient;
import com.paybridge.support.FakeStripeGateway;
import com.paybridge.support.MutableClock;
import com.paybridge.support.RecordingNotifier;
import com.paybridge.support.StripeEvents;
import com.paybridge.support.TestSupportConfiguration;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** Refunds: maker-checker approval (SR-07) and integrity under retries and concurrency (SR-08). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
class RefundTests {

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private InvitationService invitations;

    @Autowired
    private RecordingNotifier notifier;

    @Autowired
    private MutableClock clock;

    @Autowired
    private FakeStripeGateway stripe;

    private Accounts accounts;
    private UUID merchant;
    private TestUser owner;
    private TestUser secondOwner;
    private ApiClient operator;

    @BeforeEach
    void setUp() {
        accounts = new Accounts(port, invitations, notifier, clock);
        merchant = Accounts.connectedMerchant();
        owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        secondOwner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        operator = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, merchant));
    }

    private static HttpResponse<String> refund(ApiClient client, UUID payment, long amount, String key) {
        return client.post("/api/payments/" + payment + "/refunds", "{\"amount\":" + amount + "}", Map.of("Idempotency-Key", key));
    }

    private static String key() {
        return "test-" + UUID.randomUUID();
    }

    private static String paymentStatus(UUID payment) {
        return TestcontainersConfiguration.ownerJdbc().sql("SELECT status || ':' || refunded_amount FROM payments WHERE id = :id")
            .param("id", payment).query(String.class).single();
    }

    private long stripeRefundsFor(UUID payment) {
        String intent = "pi_test_" + payment;
        return stripe.refunds().stream().filter(r -> r.paymentIntentId().equals(intent)).count();
    }

    @Test
    void aRefundAtOrBelowTheThresholdExecutesWithoutApproval() {
        UUID payment = Accounts.paidPayment(merchant, 20_000);

        HttpResponse<String> response = refund(operator, payment, 10_000, key());

        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
        assertThat(JsonPath.<String>read(response.body(), "$.status")).isEqualTo("SUCCEEDED");
        assertThat(stripeRefundsFor(payment)).isEqualTo(1);
        assertThat(stripe.refunds().get(stripe.refunds().size() - 1).refundId().toString())
            .as("PayBridge's refund id is Stripe's idempotency key").isEqualTo(JsonPath.read(response.body(), "$.id"));
        assertThat(paymentStatus(payment)).isEqualTo("PARTIALLY_REFUNDED:10000");
    }

    @Test
    void anAboveThresholdRefundWaitsForASecondOwnerAndSelfApprovalIsRefused() {
        UUID payment = Accounts.paidPayment(merchant, 50_000);
        ApiClient requester = accounts.login(owner);

        HttpResponse<String> requested = refund(requester, payment, 30_000, key());
        assertThat(requested.statusCode()).isEqualTo(201);
        assertThat(JsonPath.<String>read(requested.body(), "$.status")).isEqualTo("PENDING_APPROVAL");
        assertThat(stripeRefundsFor(payment)).as("nothing sent to Stripe yet").isZero();
        String id = JsonPath.read(requested.body(), "$.id");

        assertThat(requester.post("/api/refunds/" + id + "/approve", "{}").statusCode()).isEqualTo(403);
        assertThat(requester.get("/api/audit").body()).contains("refund_self_approval_denied");
        assertThat(stripeRefundsFor(payment)).isZero();

        HttpResponse<String> approved = accounts.login(secondOwner).post("/api/refunds/" + id + "/approve", "{}");
        assertThat(approved.statusCode()).as(approved.body()).isEqualTo(200);
        assertThat(JsonPath.<String>read(approved.body(), "$.status")).isEqualTo("SUCCEEDED");
        assertThat(stripeRefundsFor(payment)).isEqualTo(1);
        assertThat(paymentStatus(payment)).isEqualTo("PARTIALLY_REFUNDED:30000");
    }

    @Test
    void aSingleOwnerMerchantCannotExecuteAboveThresholdRefunds() {
        UUID solo = Accounts.connectedMerchant();
        ApiClient onlyOwner = accounts.login(accounts.enrol(Role.MERCHANT_OWNER, solo));
        ApiClient soloOperator = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, solo));
        UUID payment = Accounts.paidPayment(solo, 50_000);

        String id = JsonPath.read(refund(soloOperator, payment, 30_000, key()).body(), "$.id");
        assertThat(onlyOwner.post("/api/refunds/" + id + "/approve", "{}").statusCode()).isEqualTo(409);
        assertThat(stripeRefundsFor(payment)).isZero();
    }

    @Test
    void aRejectedRefundIsNeverSentAndFreesTheAmount() {
        UUID payment = Accounts.paidPayment(merchant, 20_000);
        String id = JsonPath.read(refund(operator, payment, 20_000, key()).body(), "$.id");
        assertThat(refund(operator, payment, 1_000, key()).statusCode()).as("fully reserved while pending").isEqualTo(409);

        assertThat(accounts.login(owner).post("/api/refunds/" + id + "/reject", "{}").statusCode()).isEqualTo(200);

        assertThat(stripeRefundsFor(payment)).isZero();
        assertThat(refund(operator, payment, 1_000, key()).statusCode()).isEqualTo(201);
    }

    @Test
    void refundsCannotExceedTheAmountPaidOrTouchUnpaidPayments() {
        UUID payment = Accounts.paidPayment(merchant, 8_000);
        assertThat(refund(operator, payment, 8_001, key()).statusCode()).isEqualTo(409);
        assertThat(refund(operator, payment, 5_000, key()).statusCode()).isEqualTo(201);
        assertThat(refund(operator, payment, 3_001, key()).statusCode()).isEqualTo(409);
        assertThat(refund(operator, payment, 3_000, key()).statusCode()).isEqualTo(201);
        assertThat(paymentStatus(payment)).isEqualTo("REFUNDED:8000");

        String open = JsonPath.read(operator.post("/api/payments", PaymentFlowTests.payment(1000, "EUR", "Unpaid")).body(), "$.id");
        assertThat(refund(operator, UUID.fromString(open), 500, key()).statusCode()).isEqualTo(409);
    }

    @Test
    void theSameIdempotencyKeyCreatesOneRefund() {
        UUID payment = Accounts.paidPayment(merchant, 20_000);
        String key = key();

        HttpResponse<String> first = refund(operator, payment, 4_000, key);
        HttpResponse<String> second = refund(operator, payment, 4_000, key);

        assertThat(first.statusCode()).isEqualTo(201);
        assertThat(second.statusCode()).isEqualTo(200);
        assertThat(second.headers().firstValue("Idempotent-Replayed")).hasValue("true");
        assertThat(JsonPath.<String>read(second.body(), "$.id")).isEqualTo(JsonPath.read(first.body(), "$.id"));
        assertThat(stripeRefundsFor(payment)).isEqualTo(1);
        assertThat(refund(operator, payment, 5_000, key).statusCode()).as("same key, different refund").isEqualTo(409);
    }

    @Test
    void aRefundRequestWithoutAnIdempotencyKeyIsRejected() {
        UUID payment = Accounts.paidPayment(merchant, 20_000);
        assertThat(operator.post("/api/payments/" + payment + "/refunds", "{\"amount\":1000}").statusCode()).isEqualTo(400);
        assertThat(refund(operator, payment, 1_000, "short").statusCode()).as("malformed key").isEqualTo(400);
        assertThat(stripeRefundsFor(payment)).isZero();
    }

    @Test
    void twentyParallelRefundsNeverExceedTheAmountPaid() throws Exception {
        UUID payment = Accounts.paidPayment(merchant, 10_000);
        CountDownLatch start = new CountDownLatch(1);
        List<CompletableFuture<Integer>> requests = IntStream.range(0, 20)
            .mapToObj(i -> CompletableFuture.supplyAsync(() -> {
                try {
                    start.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return refund(operator, payment, 1_000, key()).statusCode();
            }))
            .toList();
        start.countDown();

        long created = 0;
        for (CompletableFuture<Integer> request : requests) {
            int status = request.get();
            assertThat(status).isIn(201, 409);
            created += status == 201 ? 1 : 0;
        }
        assertThat(created).isEqualTo(10);
        assertThat(paymentStatus(payment)).isEqualTo("REFUNDED:10000");
        assertThat(stripeRefundsFor(payment)).isEqualTo(10);
    }

    @Test
    void anotherMerchantsPaymentCannotBeRefunded() {
        UUID payment = Accounts.paidPayment(merchant, 20_000);
        ApiClient stranger = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, Accounts.connectedMerchant()));
        assertThat(refund(stranger, payment, 1_000, key()).statusCode()).isEqualTo(404);
        assertThat(stripeRefundsFor(payment)).isZero();
    }

    @Test
    void aPendingStripeRefundCompletesFromTheVerifiedWebhook() {
        UUID payment = Accounts.paidPayment(merchant, 20_000);
        stripe.setRefundStatus("pending");
        String id;
        try {
            HttpResponse<String> response = refund(operator, payment, 2_000, key());
            assertThat(JsonPath.<String>read(response.body(), "$.status")).isEqualTo("PROCESSING");
            id = JsonPath.read(response.body(), "$.id");
        } finally {
            stripe.setRefundStatus("succeeded");
        }
        String event = StripeEvents.refundUpdated(StripeEvents.newEventId(), merchant, UUID.fromString(id), "succeeded");
        HttpResponse<String> delivered = accounts.client().postRaw("/api/webhooks/stripe", event, "application/json",
            Map.of("Stripe-Signature", StripeEvents.signatureNow(event, StripeEvents.PLATFORM_SECRET)));

        assertThat(delivered.statusCode()).isEqualTo(200);
        assertThat(paymentStatus(payment)).isEqualTo("PARTIALLY_REFUNDED:2000");
    }
}
