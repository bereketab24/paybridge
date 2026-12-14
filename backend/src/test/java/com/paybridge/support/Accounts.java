package com.paybridge.support;

import static com.paybridge.support.ApiClient.json;
import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import com.paybridge.TestcontainersConfiguration;
import com.paybridge.identity.InvitationService;
import com.paybridge.platform.Role;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;

/**
 * Creates real accounts for integration tests through the production invitation and login flows,
 * and keeps the test authenticator in step with the shared test clock.
 */
public final class Accounts {

    /** Generated per run, so the repository holds no credential-shaped literals. */
    public static final String PASSWORD = "pw-" + UUID.randomUUID();

    private final int port;
    private final InvitationService invitations;
    private final RecordingNotifier notifier;
    private final MutableClock clock;

    public Accounts(int port, InvitationService invitations, RecordingNotifier notifier, MutableClock clock) {
        this.port = port;
        this.invitations = invitations;
        this.notifier = notifier;
        this.clock = clock;
    }

    public record TestUser(String email, String secret) {
    }

    public ApiClient client() {
        return new ApiClient(port);
    }

    public static String uniqueEmail() {
        return "user-" + UUID.randomUUID() + "@example.test";
    }

    /** A merchant row created directly as the schema owner; onboarding itself is tested through the API. */
    public static UUID merchant() {
        UUID id = UUID.randomUUID();
        TestcontainersConfiguration.ownerJdbc().sql("INSERT INTO merchants (id, name) VALUES (:id, :name)")
            .param("id", id).param("name", "Merchant " + id.toString().substring(0, 8)).update();
        return id;
    }

    /** A merchant with a (fake) connected Stripe account, ready to take payments. */
    public static UUID connectedMerchant() {
        UUID id = merchant();
        TestcontainersConfiguration.ownerJdbc().sql("UPDATE merchants SET stripe_account_id = :account WHERE id = :id")
            .param("account", stripeAccount(id)).param("id", id).update();
        return id;
    }

    /** A payment the customer has already paid, as if Stripe's completed event had arrived. */
    public static UUID paidPayment(UUID merchantId, long amount) {
        UUID id = UUID.randomUUID();
        TestcontainersConfiguration.ownerJdbc().sql("""
                INSERT INTO payments (id, merchant_id, amount, currency, description, status, created_by,
                                      stripe_checkout_session_id, stripe_payment_intent_id, paid_at)
                VALUES (:id, :merchant, :amount, 'eur', 'Paid order', 'PAID', 'test', :session, :intent, now())
                """)
            .param("id", id).param("merchant", merchantId).param("amount", amount)
            .param("session", "cs_test_" + id).param("intent", "pi_test_" + id).update();
        return id;
    }

    public static String stripeAccount(UUID merchantId) {
        return "acct_fake" + merchantId.toString().replace("-", "").substring(0, 12);
    }

    public static UUID userId(String email) {
        return TestcontainersConfiguration.ownerJdbc().sql("SELECT id FROM users WHERE email = :email")
            .param("email", email).query(UUID.class).single();
    }

    /** Invites directly through the service, then enrols through the API. */
    public TestUser enrol(Role role, UUID merchantId) {
        String email = uniqueEmail();
        invitations.invite(email, role, merchantId, null);
        return acceptInvitation(email);
    }

    /** Completes an invitation that was already sent to {@code email}. */
    public TestUser acceptInvitation(String email) {
        String token = notifier.latestToken(email, "/invite");
        ApiClient browser = client();
        HttpResponse<String> accepted = browser.post("/api/invitations/accept", json("token", token, "password", PASSWORD));
        assertThat(accepted.statusCode()).as(accepted.body()).isEqualTo(200);
        String secret = JsonPath.read(accepted.body(), "$.secret");
        HttpResponse<String> confirmed = browser.post("/api/invitations/confirm", json("token", token, "code", currentCode(secret)));
        assertThat(confirmed.statusCode()).as(confirmed.body()).isEqualTo(204);
        return new TestUser(email, secret);
    }

    public ApiClient login(TestUser user) {
        ApiClient browser = client();
        HttpResponse<String> password = browser.post("/api/auth/login", json("email", user.email(), "password", PASSWORD));
        assertThat(password.statusCode()).as(password.body()).isEqualTo(200);
        HttpResponse<String> mfa = browser.post("/api/auth/mfa", json("code", nextCode(user)));
        assertThat(mfa.statusCode()).as(mfa.body()).isEqualTo(200);
        return browser;
    }

    public void stepUp(ApiClient browser, TestUser user) {
        HttpResponse<String> response = browser.post("/api/auth/step-up", json("code", nextCode(user)));
        assertThat(response.statusCode()).as(response.body()).isEqualTo(204);
    }

    /** Creates an API key as the given (logged-in) owner, with step-up, and returns the key. */
    public String createApiKey(ApiClient owner, TestUser ownerUser, String label) {
        stepUp(owner, ownerUser);
        HttpResponse<String> created = owner.post("/api/api-keys", json("label", label));
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        return JsonPath.read(created.body(), "$.key");
    }

    public String currentCode(String secret) {
        return TestTotp.code(secret, clock.instant().getEpochSecond());
    }

    /** Moves to the next 30-second step, as a user waiting for a new code would. */
    public String nextCode(TestUser user) {
        clock.advance(Duration.ofSeconds(30));
        return currentCode(user.secret());
    }
}
