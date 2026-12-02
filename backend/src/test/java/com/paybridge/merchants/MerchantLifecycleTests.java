package com.paybridge.merchants;

import static com.paybridge.support.ApiClient.json;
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
import com.paybridge.support.TestSupportConfiguration;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** Merchant onboarding and suspension (F1), user management with step-up (F2, SR-13) and MFA reset (SR-02). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
class MerchantLifecycleTests {

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private InvitationService invitations;

    @Autowired
    private RecordingNotifier notifier;

    @Autowired
    private MutableClock clock;

    private Accounts accounts;

    @BeforeEach
    void setUp() {
        accounts = new Accounts(port, invitations, notifier, clock);
        clock.advance(Duration.ofSeconds(61));
    }

    @Test
    void adminOnboardsAMerchantAndItsOwnerEnrols() {
        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));
        String ownerEmail = Accounts.uniqueEmail();

        HttpResponse<String> created = admin.post("/api/admin/merchants", json("name", "Lakeside Coffee", "ownerEmail", ownerEmail));
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        String merchantId = JsonPath.read(created.body(), "$.id");
        assertThat(created.body()).doesNotContain("stripeAccountId");

        ApiClient owner = accounts.login(accounts.acceptInvitation(ownerEmail));
        HttpResponse<String> own = owner.get("/api/merchant");
        assertThat(JsonPath.<String>read(own.body(), "$.id")).isEqualTo(merchantId);
        assertThat(JsonPath.<String>read(own.body(), "$.name")).isEqualTo("Lakeside Coffee");
        assertThat(admin.get("/api/admin/merchants").body()).contains(merchantId);

        assertThat(admin.get("/api/audit").body()).contains("merchant_onboarded").contains(merchantId);
        assertThat(owner.get("/api/audit").body()).as("platform events stay with the platform").doesNotContain("merchant_onboarded");
    }

    @Test
    void roleChangesNeedStepUpAndEndTheUsersSessions() {
        UUID merchant = Accounts.merchant();
        TestUser owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        ApiClient ownerClient = accounts.login(owner);
        String operatorEmail = Accounts.uniqueEmail();
        assertThat(ownerClient.post("/api/users/invitations", json("email", operatorEmail, "role", "MERCHANT_OPERATOR"))
            .statusCode()).isEqualTo(202);
        TestUser operator = accounts.acceptInvitation(operatorEmail);
        ApiClient operatorClient = accounts.login(operator);
        UUID operatorId = Accounts.userId(operatorEmail);

        HttpResponse<String> withoutStepUp = ownerClient.put("/api/users/" + operatorId + "/role", json("role", "AUDITOR"));
        assertThat(withoutStepUp.statusCode()).isEqualTo(401);
        assertThat(withoutStepUp.body()).contains("urn:paybridge:problem:step-up-required");

        accounts.stepUp(ownerClient, owner);
        assertThat(ownerClient.put("/api/users/" + operatorId + "/role", json("role", "AUDITOR")).statusCode()).isEqualTo(204);

        assertThat(operatorClient.get("/api/auth/me").statusCode()).as("old session ended").isEqualTo(401);
        assertThat(accounts.login(operator).get("/api/auth/me").body()).contains("\"role\":\"AUDITOR\"");
        assertThat(ownerClient.get("/api/audit").body()).contains("user_invited").contains("role_changed");
    }

    @Test
    void aMerchantAlwaysKeepsAnOwner() {
        UUID merchant = Accounts.merchant();
        TestUser first = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        TestUser second = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        ApiClient firstClient = accounts.login(first);
        accounts.stepUp(firstClient, first);

        assertThat(firstClient.put("/api/users/" + Accounts.userId(first.email()) + "/role", json("role", "AUDITOR"))
            .statusCode()).as("nobody changes their own role").isEqualTo(400);
        assertThat(firstClient.put("/api/users/" + Accounts.userId(second.email()) + "/role", json("role", "AUDITOR"))
            .statusCode()).isEqualTo(204);

        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));
        assertThat(admin.delete("/api/admin/merchants/" + merchant + "/owners/" + Accounts.userId(first.email()))
            .statusCode()).as("the last owner stays").isEqualTo(409);
    }

    @Test
    void removedUsersCannotLogIn() {
        UUID merchant = Accounts.merchant();
        ApiClient owner = accounts.login(accounts.enrol(Role.MERCHANT_OWNER, merchant));
        TestUser operator = accounts.enrol(Role.MERCHANT_OPERATOR, merchant);
        ApiClient operatorClient = accounts.login(operator);

        assertThat(owner.delete("/api/users/" + Accounts.userId(operator.email())).statusCode()).isEqualTo(204);

        assertThat(operatorClient.get("/api/auth/me").statusCode()).isEqualTo(401);
        assertThat(accounts.client().post("/api/auth/login", json("email", operator.email(), "password", Accounts.PASSWORD))
            .statusCode()).isEqualTo(401);
    }

    @Test
    void mfaResetReplacesTheAuthenticatorAndNeedsThePassword() {
        UUID merchant = Accounts.merchant();
        TestUser owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        TestUser otherOwner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        ApiClient ownerClient = accounts.login(owner);
        TestUser operator = accounts.enrol(Role.MERCHANT_OPERATOR, merchant);
        ApiClient operatorClient = accounts.login(operator);

        assertThat(ownerClient.post("/api/users/" + Accounts.userId(otherOwner.email()) + "/mfa-reset", "{}").statusCode())
            .as("owners cannot reset another owner").isEqualTo(403);
        assertThat(ownerClient.post("/api/users/" + Accounts.userId(operator.email()) + "/mfa-reset", "{}").statusCode())
            .isEqualTo(202);

        assertThat(operatorClient.get("/api/auth/me").statusCode()).as("sessions end at once").isEqualTo(401);
        ApiClient oldPhone = accounts.client();
        oldPhone.post("/api/auth/login", json("email", operator.email(), "password", Accounts.PASSWORD));
        assertThat(oldPhone.post("/api/auth/mfa", json("code", accounts.nextCode(operator))).statusCode())
            .as("the old authenticator stops working").isEqualTo(401);

        String token = notifier.latestToken(operator.email(), "/mfa-reset");
        ApiClient reset = accounts.client();
        assertThat(reset.post("/api/mfa-reset/accept", json("token", token, "password", "pw-wrong-" + UUID.randomUUID()))
            .statusCode()).isEqualTo(400);
        HttpResponse<String> accepted = reset.post("/api/mfa-reset/accept", json("token", token, "password", Accounts.PASSWORD));
        assertThat(accepted.statusCode()).as(accepted.body()).isEqualTo(200);
        String newSecret = JsonPath.read(accepted.body(), "$.secret");
        assertThat(reset.post("/api/mfa-reset/confirm", json("token", token, "code", accounts.currentCode(newSecret)))
            .statusCode()).isEqualTo(204);
        assertThat(reset.post("/api/mfa-reset/confirm", json("token", token, "code", accounts.currentCode(newSecret)))
            .statusCode()).as("the link works once").isEqualTo(400);

        assertThat(accounts.login(new TestUser(operator.email(), newSecret)).get("/api/auth/me").statusCode()).isEqualTo(200);

        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));
        assertThat(admin.post("/api/admin/merchants/" + merchant + "/owners/" + Accounts.userId(otherOwner.email())
            + "/mfa-reset", "{}").statusCode()).as("admins reset owners").isEqualTo(202);
    }

    @Test
    void suspendingAMerchantEndsItsSessionsAndBlocksLogin() {
        UUID merchant = Accounts.merchant();
        TestUser owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        ApiClient ownerClient = accounts.login(owner);
        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));

        assertThat(admin.post("/api/admin/merchants/" + merchant + "/suspend", "{}").statusCode()).isEqualTo(204);
        assertThat(ownerClient.get("/api/merchant").statusCode()).isEqualTo(401);
        assertThat(accounts.client().post("/api/auth/login", json("email", owner.email(), "password", Accounts.PASSWORD))
            .statusCode()).isEqualTo(401);

        assertThat(admin.post("/api/admin/merchants/" + merchant + "/reactivate", "{}").statusCode()).isEqualTo(204);
        assertThat(accounts.login(owner).get("/api/merchant").statusCode()).isEqualTo(200);
    }

    @Test
    void adminActionsOnUnknownMerchantsReturn404() {
        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));
        assertThat(admin.post("/api/admin/merchants/" + UUID.randomUUID() + "/suspend", "{}").statusCode()).isEqualTo(404);
    }
}
