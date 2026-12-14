package com.paybridge;

import static org.assertj.core.api.Assertions.assertThat;

import com.paybridge.identity.InvitationService;
import com.paybridge.platform.Role;
import com.paybridge.support.Accounts;
import com.paybridge.support.ApiClient;
import com.paybridge.support.MutableClock;
import com.paybridge.support.RecordingNotifier;
import com.paybridge.support.TestSupportConfiguration;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * SR-05: every endpoint has an explicit rule, every "No" in the permission matrix returns 403, and
 * every protected endpoint returns 401 without a session.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
class AccessControlTests {

    /** The only endpoints reachable without a session; each one takes a credential or single-use token. */
    private static final Set<String> PUBLIC = Set.of(
        "GET /api/auth/csrf", "POST /api/auth/login", "POST /api/auth/mfa",
        "POST /api/invitations/accept", "POST /api/invitations/confirm",
        "POST /api/password-reset/request", "POST /api/password-reset/complete",
        "POST /api/mfa-reset/accept", "POST /api/mfa-reset/confirm",
        "POST /api/webhooks/stripe", "POST /api/webhooks/stripe/connect");

    private static final UUID ANY = UUID.fromString("00000000-0000-4000-8000-000000000001");

    @Value("${local.server.port}")
    private int port;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mappings;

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
    }

    @Test
    void everyEndpointHasAnExplicitAuthorizationRule() {
        List<String> withoutRule = new ArrayList<>();
        Set<String> publicSeen = new HashSet<>();
        mappings.getHandlerMethods().forEach((info, handler) -> {
            if (!handler.getBeanType().getPackageName().startsWith("com.paybridge")) {
                return;
            }
            boolean ruled = handler.hasMethodAnnotation(PreAuthorize.class)
                || AnnotatedElementUtils.hasAnnotation(handler.getBeanType(), PreAuthorize.class);
            for (var method : info.getMethodsCondition().getMethods()) {
                for (String pattern : info.getPatternValues()) {
                    String endpoint = method + " " + pattern;
                    if (PUBLIC.contains(endpoint)) {
                        publicSeen.add(endpoint);
                    } else if (!ruled) {
                        withoutRule.add(endpoint);
                    }
                }
            }
        });
        assertThat(withoutRule).as("endpoints without @PreAuthorize").isEmpty();
        assertThat(publicSeen).as("public endpoints").containsExactlyInAnyOrderElementsOf(PUBLIC);
    }

    @Test
    void everyDenialInThePermissionMatrixReturns403() {
        UUID merchant = Accounts.merchant();
        Map<Role, ApiClient> callers = new EnumMap<>(Role.class);
        callers.put(Role.PLATFORM_ADMIN, accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null)));
        for (Role role : List.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR)) {
            callers.put(role, accounts.login(accounts.enrol(role, merchant)));
        }
        Accounts.TestUser keyOwner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        String key = accounts.createApiKey(accounts.login(keyOwner), keyOwner, "matrix test");
        callers.put(Role.API_CLIENT, accounts.client().withApiKey(key));

        List<String> wrong = new ArrayList<>();
        for (Rule rule : rules(merchant)) {
            callers.forEach((role, client) -> {
                if (!rule.allowed().contains(role)) {
                    HttpResponse<String> response = rule.call().apply(client);
                    if (response.statusCode() != 403) {
                        wrong.add(role + " " + rule.name() + " -> " + response.statusCode() + " " + response.body());
                    }
                }
            });
        }
        assertThat(wrong).as("calls the matrix denies but did not return 403").isEmpty();
    }

    @Test
    void protectedEndpointsReturn401WithoutASession() {
        List<String> wrong = new ArrayList<>();
        for (Rule rule : rules(ANY)) {
            HttpResponse<String> response = rule.call().apply(accounts.client());
            if (response.statusCode() != 401) {
                wrong.add(rule.name() + " -> " + response.statusCode());
            }
        }
        assertThat(wrong).isEmpty();
    }

    private record Rule(String name, Set<Role> allowed, Function<ApiClient, HttpResponse<String>> call) {
    }

    /** One entry per protected endpoint, with the roles the matrix allows. Bodies are valid, so only authorization can fail. */
    private static List<Rule> rules(UUID merchant) {
        String admin = "/api/admin/merchants/" + merchant;
        Set<Role> adminOnly = EnumSet.of(Role.PLATFORM_ADMIN);
        Set<Role> ownerOnly = EnumSet.of(Role.MERCHANT_OWNER);
        return List.of(
            new Rule("GET /api/merchant", EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR, Role.API_CLIENT),
                c -> c.get("/api/merchant")),
            new Rule("POST /api/admin/merchants", adminOnly,
                c -> c.post("/api/admin/merchants", ApiClient.json("name", "Denied Ltd", "ownerEmail", Accounts.uniqueEmail()))),
            new Rule("GET /api/admin/merchants", adminOnly, c -> c.get("/api/admin/merchants")),
            new Rule("POST suspend", adminOnly, c -> c.post(admin + "/suspend", "{}")),
            new Rule("POST reactivate", adminOnly, c -> c.post(admin + "/reactivate", "{}")),
            new Rule("GET owners", adminOnly, c -> c.get(admin + "/owners")),
            new Rule("POST owner invitation", adminOnly,
                c -> c.post(admin + "/owners/invitations", ApiClient.json("email", Accounts.uniqueEmail()))),
            new Rule("DELETE owner", adminOnly, c -> c.delete(admin + "/owners/" + ANY)),
            new Rule("POST owner MFA reset", adminOnly, c -> c.post(admin + "/owners/" + ANY + "/mfa-reset", "{}")),
            new Rule("GET /api/users", ownerOnly, c -> c.get("/api/users")),
            new Rule("POST user invitation", ownerOnly,
                c -> c.post("/api/users/invitations", ApiClient.json("email", Accounts.uniqueEmail(), "role", "AUDITOR"))),
            new Rule("PUT user role", ownerOnly, c -> c.put("/api/users/" + ANY + "/role", ApiClient.json("role", "AUDITOR"))),
            new Rule("DELETE user", ownerOnly, c -> c.delete("/api/users/" + ANY)),
            new Rule("POST user MFA reset", ownerOnly, c -> c.post("/api/users/" + ANY + "/mfa-reset", "{}")),
            new Rule("GET /api/audit", EnumSet.of(Role.PLATFORM_ADMIN, Role.MERCHANT_OWNER, Role.AUDITOR),
                c -> c.get("/api/audit")),
            new Rule("GET /api/audit/verify", adminOnly, c -> c.get("/api/audit/verify")),
            new Rule("POST /api/payments", EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.API_CLIENT),
                c -> c.post("/api/payments", "{\"amount\":1000,\"currency\":\"EUR\",\"description\":\"denied\"}")),
            new Rule("GET /api/payments", EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR, Role.API_CLIENT),
                c -> c.get("/api/payments")),
            new Rule("GET /api/payments/{id}", EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR, Role.API_CLIENT),
                c -> c.get("/api/payments/" + ANY)),
            new Rule("GET /api/payments/export", EnumSet.of(Role.MERCHANT_OWNER, Role.AUDITOR), c -> c.get("/api/payments/export")),
            new Rule("GET /api/admin/merchants/summary", adminOnly, c -> c.get("/api/admin/merchants/summary")),
            new Rule("POST /api/merchant/payout-link", ownerOnly, c -> c.post("/api/merchant/payout-link", "{}")),
            new Rule("POST refund", EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.API_CLIENT),
                c -> c.post("/api/payments/" + ANY + "/refunds", "{\"amount\":100}", Map.of("Idempotency-Key", "matrix-" + UUID.randomUUID()))),
            new Rule("GET /api/refunds", EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR, Role.API_CLIENT),
                c -> c.get("/api/refunds")),
            new Rule("POST approve refund", ownerOnly, c -> c.post("/api/refunds/" + ANY + "/approve", "{}")),
            new Rule("POST reject refund", ownerOnly, c -> c.post("/api/refunds/" + ANY + "/reject", "{}")),
            new Rule("GET /api/api-keys", ownerOnly, c -> c.get("/api/api-keys")),
            new Rule("POST /api/api-keys", ownerOnly, c -> c.post("/api/api-keys", ApiClient.json("label", "denied"))),
            new Rule("POST rotate key", ownerOnly, c -> c.post("/api/api-keys/" + ANY + "/rotate", "{}")),
            new Rule("DELETE key", ownerOnly, c -> c.delete("/api/api-keys/" + ANY)));
    }
}
