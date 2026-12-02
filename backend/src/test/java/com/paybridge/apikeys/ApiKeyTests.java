package com.paybridge.apikeys;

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
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** SR-12 API key lifecycle and SR-13 step-up for key creation and rotation. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
class ApiKeyTests {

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
    private TestUser owner;
    private ApiClient ownerClient;

    @BeforeEach
    void setUp() {
        accounts = new Accounts(port, invitations, notifier, clock);
        merchant = Accounts.merchant();
        owner = accounts.enrol(Role.MERCHANT_OWNER, merchant);
        ownerClient = accounts.login(owner);
    }

    @Test
    void creatingAKeyNeedsStepUpAndShowsTheKeyOnce() {
        HttpResponse<String> withoutStepUp = ownerClient.post("/api/api-keys", json("label", "Shop backend"));
        assertThat(withoutStepUp.statusCode()).isEqualTo(401);
        assertThat(withoutStepUp.body()).contains("step-up-required");

        accounts.stepUp(ownerClient, owner);
        HttpResponse<String> created = ownerClient.post("/api/api-keys", json("label", "Shop backend"));
        assertThat(created.statusCode()).isEqualTo(201);
        assertThat(created.headers().firstValue("Cache-Control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
        String key = JsonPath.read(created.body(), "$.key");
        String keyId = JsonPath.read(created.body(), "$.keyId");
        assertThat(key).matches("pb_test_[a-z0-9]{8}_[A-Za-z0-9_-]{43}").startsWith("pb_test_" + keyId + "_");

        String secretPart = key.substring(("pb_test_" + keyId + "_").length());
        String listing = ownerClient.get("/api/api-keys").body();
        assertThat(listing).contains("pb_test_" + keyId).doesNotContain(secretPart).doesNotContain("hash");

        List<String> stored = TestcontainersConfiguration.ownerJdbc()
            .sql("SELECT concat_ws('|', key_id, secret_hash, label) FROM api_keys WHERE merchant_id = :m")
            .param("m", merchant).query(String.class).list();
        assertThat(stored).hasSize(1);
        assertThat(stored.get(0)).doesNotContain(secretPart).doesNotContain(key);
        assertThat(ownerClient.get("/api/audit").body()).contains("api_key_created").doesNotContain(secretPart);
    }

    @Test
    void aKeyAuthenticatesAsItsMerchantWithOperatorLevelAccessOnly() {
        String key = accounts.createApiKey(ownerClient, owner, "Shop backend");
        ApiClient backend = accounts.client().withApiKey(key);

        HttpResponse<String> own = backend.get("/api/merchant");
        assertThat(own.statusCode()).isEqualTo(200);
        assertThat(JsonPath.<String>read(own.body(), "$.id")).isEqualTo(merchant.toString());
        assertThat(backend.get("/api/users").statusCode()).isEqualTo(403);
        assertThat(backend.post("/api/api-keys", json("label", "self-issued")).statusCode())
            .as("no CSRF token needed, but still forbidden").isEqualTo(403);
        assertThat(backend.cookie("SESSION")).as("no session is created for API clients").isEmpty();
    }

    @Test
    void revokedKeysFailOnTheirNextRequest() {
        String key = accounts.createApiKey(ownerClient, owner, "Shop backend");
        ApiClient backend = accounts.client().withApiKey(key);
        assertThat(backend.get("/api/merchant").statusCode()).isEqualTo(200);

        String id = JsonPath.read(ownerClient.get("/api/api-keys").body(), "$[0].id");
        assertThat(ownerClient.delete("/api/api-keys/" + id).statusCode()).isEqualTo(204);

        assertThat(backend.get("/api/merchant").statusCode()).isEqualTo(401);
        assertThat(ownerClient.get("/api/audit").body()).contains("api_key_revoked");
    }

    @Test
    void rotationReplacesTheKeyAtOnce() {
        String oldKey = accounts.createApiKey(ownerClient, owner, "Shop backend");
        String id = JsonPath.read(ownerClient.get("/api/api-keys").body(), "$[0].id");

        HttpResponse<String> rotated = ownerClient.post("/api/api-keys/" + id + "/rotate", "{}");
        assertThat(rotated.statusCode()).as("still inside the step-up window").isEqualTo(201);
        String newKey = JsonPath.read(rotated.body(), "$.key");

        assertThat(accounts.client().withApiKey(oldKey).get("/api/merchant").statusCode()).isEqualTo(401);
        assertThat(accounts.client().withApiKey(newKey).get("/api/merchant").statusCode()).isEqualTo(200);
    }

    @Test
    void forgedAndMalformedKeysAreRejected() {
        String key = accounts.createApiKey(ownerClient, owner, "Shop backend");
        String forged = key.substring(0, key.length() - 4) + (key.endsWith("AAAA") ? "BBBB" : "AAAA");

        assertThat(accounts.client().withApiKey(forged).get("/api/merchant").statusCode()).isEqualTo(401);
        assertThat(accounts.client().withApiKey("pb_test_nope").get("/api/merchant").statusCode()).isEqualTo(401);
        assertThat(accounts.client().withApiKey("' OR 1=1 --").get("/api/merchant").statusCode()).isEqualTo(401);
    }

    @Test
    void anotherMerchantsKeyIsNotFound() {
        accounts.createApiKey(ownerClient, owner, "Shop backend");
        String id = JsonPath.read(ownerClient.get("/api/api-keys").body(), "$[0].id");

        TestUser otherOwner = accounts.enrol(Role.MERCHANT_OWNER, Accounts.merchant());
        ApiClient other = accounts.login(otherOwner);
        accounts.stepUp(other, otherOwner);
        assertThat(other.delete("/api/api-keys/" + id).statusCode()).isEqualTo(404);
        assertThat(other.post("/api/api-keys/" + id + "/rotate", "{}").statusCode()).isEqualTo(404);
    }

    @Test
    void keysOfASuspendedMerchantStopWorking() {
        String key = accounts.createApiKey(ownerClient, owner, "Shop backend");
        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));
        assertThat(admin.post("/api/admin/merchants/" + merchant + "/suspend", "{}").statusCode()).isEqualTo(204);
        assertThat(accounts.client().withApiKey(key).get("/api/merchant").statusCode()).isEqualTo(401);
    }
}
