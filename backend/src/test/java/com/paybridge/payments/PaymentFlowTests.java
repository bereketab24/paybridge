package com.paybridge.payments;

import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import com.paybridge.TestcontainersConfiguration;
import com.paybridge.identity.InvitationService;
import com.paybridge.platform.Role;
import com.paybridge.stripe.StripeGateway;
import com.paybridge.support.Accounts;
import com.paybridge.support.Accounts.TestUser;
import com.paybridge.support.ApiClient;
import com.paybridge.support.FakeStripeGateway;
import com.paybridge.support.MutableClock;
import com.paybridge.support.RecordingNotifier;
import com.paybridge.support.TestSupportConfiguration;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** Payment creation, validation and views (F4, F8, SR-06, SR-09). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
class PaymentFlowTests {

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
    private ApiClient operator;

    @BeforeEach
    void setUp() {
        accounts = new Accounts(port, invitations, notifier, clock);
        merchant = Accounts.connectedMerchant();
        operator = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, merchant));
    }

    static String payment(Object amount, String currency, String description) {
        return "{\"amount\":" + amount + ",\"currency\":\"" + currency + "\",\"description\":\"" + description + "\"}";
    }

    @Test
    void createsAPaymentWithServerSideAmountsAndAHostedCheckout() {
        HttpResponse<String> created = operator.post("/api/payments", payment(1999, "EUR", "Order 1001"));

        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(JsonPath.<String>read(created.body(), "$.status")).isEqualTo("OPEN");
        assertThat(JsonPath.<String>read(created.body(), "$.checkoutUrl")).startsWith("https://checkout.stripe.test/");
        StripeGateway.CheckoutRequest sent = stripe.lastCheckout();
        assertThat(sent.paymentId().toString()).isEqualTo(JsonPath.read(created.body(), "$.id"));
        assertThat(sent.merchantId()).isEqualTo(merchant);
        assertThat(sent.destinationAccount()).isEqualTo(Accounts.stripeAccount(merchant));
        assertThat(sent.amount()).isEqualTo(1999);
        assertThat(sent.currency()).isEqualTo("eur");
    }

    @Test
    void rejectsAmountsAndCurrenciesOutsideTheRules() {
        List<String> invalid = List.of(
            payment(0, "EUR", "zero"), payment(-500, "EUR", "negative"), payment(49, "EUR", "below EUR minimum"),
            payment(49, "USD", "below USD minimum"), payment(199, "PLN", "below PLN minimum"),
            payment(1000001, "EUR", "over limit"), payment(1000, "GBP", "unsupported"), payment("\"10.00\"", "EUR", "text"),
            payment(1000, "EUR", "bell \\u0007 character"), "{\"currency\":\"EUR\",\"description\":\"no amount\"}");
        for (String body : invalid) {
            assertThat(operator.post("/api/payments", body).statusCode()).as(body).isEqualTo(400);
        }
        for (String body : List.of(payment(50, "EUR", "EUR minimum"), payment(50, "USD", "USD minimum"),
                payment(200, "PLN", "PLN minimum"), payment(1000000, "USD", "limit"))) {
            assertThat(operator.post("/api/payments", body).statusCode()).as(body).isEqualTo(201);
        }
    }

    @Test
    void aMerchantWithoutAStripeAccountCannotTakePayments() {
        ApiClient unconnected = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, Accounts.merchant()));
        assertThat(unconnected.post("/api/payments", payment(1000, "EUR", "Order")).statusCode()).isEqualTo(409);
    }

    @Test
    void aStripeOutageLeavesNoPaymentBehind() {
        stripe.setFailing(true);
        try {
            assertThat(operator.post("/api/payments", payment(1000, "EUR", "During outage")).statusCode()).isEqualTo(502);
        } finally {
            stripe.setFailing(false);
        }
        assertThat(operator.get("/api/payments").body()).doesNotContain("During outage");
    }

    @Test
    void apiClientsCreatePaymentsWithTheirKey() {
        TestUser owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        String key = accounts.createApiKey(accounts.login(owner), owner, "Shop backend");
        ApiClient backend = accounts.client().withApiKey(key);

        HttpResponse<String> created = backend.post("/api/payments", payment(2500, "PLN", "API order"));
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(JsonPath.<String>read(created.body(), "$.createdBy")).startsWith("API_CLIENT:pb_test_");
    }

    @Test
    void anotherMerchantsPaymentIsNotFound() {
        String id = JsonPath.read(operator.post("/api/payments", payment(1000, "EUR", "Mine")).body(), "$.id");
        ApiClient other = accounts.login(accounts.enrol(Role.MERCHANT_OPERATOR, Accounts.connectedMerchant()));

        assertThat(other.get("/api/payments/" + id).statusCode()).isEqualTo(404);
        assertThat(other.get("/api/payments").body()).doesNotContain(id);
        assertThat(operator.get("/api/payments/" + id).statusCode()).isEqualTo(200);
    }

    @Test
    void exportsNeutraliseSpreadsheetFormulas() {
        operator.post("/api/payments", payment(1000, "EUR", "=HYPERLINK(\\\"http://evil.test\\\",\\\"click\\\")"));
        ApiClient owner = accounts.login(accounts.enrol(Role.MERCHANT_OWNER, merchant));

        HttpResponse<String> csv = owner.get("/api/payments/export");
        assertThat(csv.statusCode()).isEqualTo(200);
        assertThat(csv.headers().firstValue("Content-Disposition").orElseThrow()).contains("attachment");
        assertThat(csv.body()).contains("\"'=HYPERLINK(\"\"http://evil.test\"\",\"\"click\"\")\"").contains("\"10.00\"");
    }

    @Test
    void platformAdminsSeeSummariesButNoPayments() {
        operator.post("/api/payments", payment(1000, "EUR", "Counted"));
        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));

        HttpResponse<String> summary = admin.get("/api/admin/merchants/summary");
        assertThat(summary.statusCode()).isEqualTo(200);
        assertThat(summary.body()).contains(merchant.toString()).doesNotContain("Counted");
        assertThat(admin.get("/api/payments").statusCode()).isEqualTo(403);
    }
}
