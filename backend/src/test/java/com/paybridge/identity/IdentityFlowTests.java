package com.paybridge.identity;

import static com.paybridge.support.ApiClient.json;
import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import com.paybridge.TestcontainersConfiguration;
import com.paybridge.platform.Role;
import com.paybridge.support.Accounts;
import com.paybridge.support.ApiClient;
import com.paybridge.support.MutableClock;
import com.paybridge.support.RecordingNotifier;
import com.paybridge.support.TestSupportConfiguration;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;
import org.assertj.core.api.AbstractIntegerAssert;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/**
 * End-to-end identity flows over real HTTP against PostgreSQL (SR-01 to SR-04, SR-13): invitation and
 * TOTP enrolment, two-factor login, lockout, replay protection, session rotation, step-up, logout,
 * password reset and rate limiting.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
class IdentityFlowTests {

    // Generated per run: no credential-shaped literals in the repository for secret scanners to flag.
    private static final String PASSWORD = "pw-" + UUID.randomUUID();
    private static final String NEW_PASSWORD = "pw-" + UUID.randomUUID();

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private InvitationService invitations;

    @Autowired
    private RecordingNotifier notifier;

    @Autowired
    private MutableClock clock;

    @BeforeEach
    void startNewRateLimitWindow() {
        clock.advance(Duration.ofSeconds(61));
    }

    // Invitation and enrolment

    @Test
    void invitedUserEnrolsAndMustPassBothFactors() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        ApiClient browser = client();

        HttpResponse<String> password = browser.post("/api/auth/login", json("email", user.email(), "password", PASSWORD));
        assertStatus(password).isEqualTo(200);
        assertThat(password.body()).contains("\"mfaRequired\":true");
        assertStatus(browser.get("/api/auth/me")).as("password alone is not a login").isEqualTo(401);

        HttpResponse<String> mfa = browser.post("/api/auth/mfa", json("code", nextCode(user)));
        assertStatus(mfa).isEqualTo(200);
        assertThat(JsonPath.<String>read(mfa.body(), "$.email")).isEqualTo(user.email());
        assertThat(JsonPath.<String>read(mfa.body(), "$.role")).isEqualTo("MERCHANT_OWNER");
        assertThat(mfa.body()).doesNotContain("password", "totp", "secret");
        assertStatus(browser.get("/api/auth/me")).isEqualTo(200);
    }

    @Test
    void invitationTokenWorksOnlyOnce() {
        String email = uniqueEmail();
        invitations.invite(email, Role.AUDITOR, Accounts.merchant(), null);
        String token = notifier.latestToken(email, "/invite");
        ApiClient browser = client();
        String secret = JsonPath.read(browser.post("/api/invitations/accept", json("token", token, "password", PASSWORD)).body(),
            "$.secret");
        assertStatus(browser.post("/api/invitations/confirm", json("token", token, "code", currentCode(secret))))
            .isEqualTo(204);

        assertStatus(browser.post("/api/invitations/accept", json("token", token, "password", PASSWORD)))
            .isEqualTo(400);
        assertStatus(browser.post("/api/invitations/confirm", json("token", token, "code", currentCode(secret))))
            .isEqualTo(400);
    }

    @Test
    void enrolmentRejectsWeakPasswordsAndWrongCodes() {
        String email = uniqueEmail();
        invitations.invite(email, Role.MERCHANT_OPERATOR, Accounts.merchant(), null);
        String token = notifier.latestToken(email, "/invite");
        ApiClient browser = client();

        assertStatus(browser.post("/api/invitations/accept", json("token", token, "password", "too-short")))
            .isEqualTo(400);
        assertStatus(browser.post("/api/invitations/accept", json("token", token, "password", "unbelievable")))
            .isEqualTo(400);

        HttpResponse<String> accepted = browser.post("/api/invitations/accept", json("token", token, "password", PASSWORD));
        assertStatus(accepted).isEqualTo(200);
        String secret = JsonPath.read(accepted.body(), "$.secret");
        assertThat(JsonPath.<String>read(accepted.body(), "$.otpauthUri")).startsWith("otpauth://totp/PayBridge");

        String wrong = Totp.code(Base32.decode(secret), clock.instant().getEpochSecond() / Totp.PERIOD_SECONDS + 10, 6);
        assertStatus(browser.post("/api/invitations/confirm", json("token", token, "code", wrong))).isEqualTo(400);
        assertStatus(browser.post("/api/invitations/confirm", json("token", token, "code", currentCode(secret))))
            .isEqualTo(204);
    }

    @Test
    void unknownInvitationTokenIsRejected() {
        assertStatus(client().post("/api/invitations/accept", json("token", "not-a-real-token", "password", PASSWORD))
            ).isEqualTo(400);
    }

    // Login

    @Test
    void unknownEmailAndWrongPasswordGetIdenticalResponses() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        HttpResponse<String> unknown = client().post("/api/auth/login", json("email", uniqueEmail(), "password", PASSWORD));
        HttpResponse<String> wrong = client().post("/api/auth/login", json("email", user.email(), "password", NEW_PASSWORD));

        assertStatus(unknown).isEqualTo(401);
        assertStatus(wrong).isEqualTo(401);
        assertThat(wrong.body()).isEqualTo(unknown.body());
    }

    @Test
    void fiveFailuresLockTheAccountWithoutRevealingIt() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        ApiClient attacker = client();
        String lastFailure = null;
        for (int i = 0; i < UserRepository.MAX_FAILED_LOGINS; i++) {
            HttpResponse<String> response = attacker.post("/api/auth/login",
                json("email", user.email(), "password", NEW_PASSWORD));
            assertStatus(response).isEqualTo(401);
            lastFailure = response.body();
        }

        HttpResponse<String> correct = client().post("/api/auth/login", json("email", user.email(), "password", PASSWORD));
        assertStatus(correct).as("locked account refuses the right password").isEqualTo(401);
        assertThat(correct.body()).isEqualTo(lastFailure);
    }

    @Test
    void aTotpCodeCannotBeReplayed() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        String code = nextCode(user);

        ApiClient first = client();
        first.post("/api/auth/login", json("email", user.email(), "password", PASSWORD));
        assertStatus(first.post("/api/auth/mfa", json("code", code))).isEqualTo(200);

        ApiClient second = client();
        second.post("/api/auth/login", json("email", user.email(), "password", PASSWORD));
        assertStatus(second.post("/api/auth/mfa", json("code", code))).isEqualTo(401);
    }

    @Test
    void mfaWithoutAPasswordStepIsRejected() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        assertStatus(client().post("/api/auth/mfa", json("code", nextCode(user)))).isEqualTo(401);
    }

    // Sessions

    @Test
    void sessionIdChangesAtEachStepAndCookieIsHardened() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        ApiClient browser = client();

        browser.post("/api/auth/login", json("email", user.email(), "password", PASSWORD));
        String afterPassword = browser.cookie("SESSION").orElseThrow();
        browser.post("/api/auth/mfa", json("code", nextCode(user)));
        String afterMfa = browser.cookie("SESSION").orElseThrow();

        assertThat(afterMfa).isNotEqualTo(afterPassword);
        assertThat(browser.lastSetCookie("SESSION").orElseThrow())
            .contains("HttpOnly").contains("Secure").contains("SameSite=Strict");

        ApiClient fixated = client();
        fixated.setCookie("SESSION", afterPassword);
        assertStatus(fixated.get("/api/auth/me")).as("pre-login session id is dead").isEqualTo(401);
        assertStatus(browser.get("/api/auth/me")).isEqualTo(200);
    }

    @Test
    void logoutEndsTheSession() {
        TestUser user = enrol(Role.AUDITOR);
        ApiClient browser = login(user);
        String session = browser.cookie("SESSION").orElseThrow();

        assertStatus(browser.post("/api/auth/logout", "{}")).isEqualTo(204);

        ApiClient replay = client();
        replay.setCookie("SESSION", session);
        assertStatus(replay.get("/api/auth/me")).isEqualTo(401);
    }

    @Test
    void sessionsEndEightHoursAfterLoginEvenWhenActive() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        ApiClient browser = login(user);
        clock.advance(Duration.ofHours(7));
        assertStatus(browser.get("/api/auth/me")).isEqualTo(200);
        clock.advance(Duration.ofHours(1).plusMinutes(1));
        assertStatus(browser.get("/api/auth/me")).isEqualTo(401);
    }

    @Test
    void stepUpNeedsAFreshUnusedCode() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        ApiClient browser = login(user);
        String usedForLogin = currentCode(user.secret());

        assertStatus(browser.post("/api/auth/step-up", json("code", usedForLogin))).isEqualTo(401);
        assertStatus(browser.post("/api/auth/step-up", json("code", nextCode(user)))).isEqualTo(204);
        assertStatus(browser.get("/api/auth/me")).as("session survives step-up").isEqualTo(200);
    }

    @Test
    void stepUpRequiresAnAuthenticatedSession() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        assertStatus(client().post("/api/auth/step-up", json("code", nextCode(user)))).isEqualTo(401);
    }

    // Password reset

    @Test
    void passwordResetChangesThePasswordAndEndsEverySession() {
        TestUser user = enrol(Role.MERCHANT_OWNER);
        ApiClient signedIn = login(user);

        ApiClient forgot = client();
        assertStatus(forgot.post("/api/password-reset/request", json("email", user.email()))).isEqualTo(202);
        String token = notifier.latestToken(user.email(), "/reset-password");
        assertStatus(forgot.post("/api/password-reset/complete", json("token", token, "newPassword", NEW_PASSWORD))
            ).isEqualTo(204);

        assertStatus(signedIn.get("/api/auth/me")).as("existing session revoked").isEqualTo(401);
        assertStatus(client().post("/api/auth/login", json("email", user.email(), "password", PASSWORD)))
            .isEqualTo(401);
        assertStatus(forgot.post("/api/password-reset/complete", json("token", token, "newPassword", PASSWORD))
            ).as("reset token is single use").isEqualTo(400);

        ApiClient again = client();
        assertStatus(again.post("/api/auth/login", json("email", user.email(), "password", NEW_PASSWORD)))
            .isEqualTo(200);
        assertStatus(again.post("/api/auth/mfa", json("code", nextCode(user))))
            .as("the authenticator is still required").isEqualTo(200);
    }

    @Test
    void passwordResetResponseIsTheSameForUnknownEmails() {
        assertStatus(client().post("/api/password-reset/request", json("email", uniqueEmail()))).isEqualTo(202);
    }

    // Abuse controls

    @Test
    void credentialEndpointsAreRateLimitedPerClient() {
        ApiClient attacker = client();
        for (int i = 0; i < AuthRateLimitFilter.LIMIT_PER_MINUTE; i++) {
            assertStatus(attacker.post("/api/auth/login", json("email", uniqueEmail(), "password", PASSWORD)))
                .isEqualTo(401);
        }
        assertStatus(attacker.post("/api/auth/login", json("email", uniqueEmail(), "password", PASSWORD)))
            .isEqualTo(429);
        assertStatus(client().post("/api/auth/login", json("email", uniqueEmail(), "password", PASSWORD)))
            .as("other clients are unaffected").isEqualTo(401);
    }

    @Test
    void loginWithoutCsrfTokenIsRejected() {
        assertStatus(client().postWithoutCsrf("/api/auth/login", json("email", uniqueEmail(), "password", PASSWORD))
            ).isEqualTo(403);
    }

    // Helpers

    /** Status assertion whose failure message shows the request and the response body. */
    private static AbstractIntegerAssert<?> assertStatus(HttpResponse<String> response) {
        return assertThat(response.statusCode()).as("%s %s -> %s", response.request().method(),
            response.request().uri().getPath(), response.body());
    }

    private record TestUser(String email, String secret) {
    }

    private ApiClient client() {
        return new ApiClient(port);
    }

    private static String uniqueEmail() {
        return "user-" + UUID.randomUUID() + "@example.test";
    }

    /** Runs the real invitation flow: invite, accept with a password, confirm with a first code. */
    private TestUser enrol(Role role) {
        String email = uniqueEmail();
        invitations.invite(email, role, role == Role.PLATFORM_ADMIN ? null : Accounts.merchant(), null);
        String token = notifier.latestToken(email, "/invite");
        ApiClient browser = client();
        HttpResponse<String> accepted = browser.post("/api/invitations/accept", json("token", token, "password", PASSWORD));
        assertStatus(accepted).isEqualTo(200);
        String secret = JsonPath.read(accepted.body(), "$.secret");
        assertStatus(browser.post("/api/invitations/confirm", json("token", token, "code", currentCode(secret))))
            .isEqualTo(204);
        return new TestUser(email, secret);
    }

    private ApiClient login(TestUser user) {
        ApiClient browser = client();
        assertStatus(browser.post("/api/auth/login", json("email", user.email(), "password", PASSWORD)))
            .isEqualTo(200);
        assertStatus(browser.post("/api/auth/mfa", json("code", nextCode(user)))).isEqualTo(200);
        return browser;
    }

    private String currentCode(String secret) {
        return Totp.code(Base32.decode(secret), clock.instant().getEpochSecond() / Totp.PERIOD_SECONDS, Totp.DIGITS);
    }

    /** Moves to the next 30-second step, as a user waiting for a new code would. */
    private String nextCode(TestUser user) {
        clock.advance(Duration.ofSeconds(Totp.PERIOD_SECONDS));
        return currentCode(user.secret());
    }
}
