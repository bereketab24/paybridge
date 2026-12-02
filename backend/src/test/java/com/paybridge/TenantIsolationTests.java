package com.paybridge;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.jayway.jsonpath.JsonPath;
import com.paybridge.identity.InvitationService;
import com.paybridge.platform.Role;
import com.paybridge.platform.TenantContext;
import com.paybridge.support.Accounts;
import com.paybridge.support.Accounts.TestUser;
import com.paybridge.support.ApiClient;
import com.paybridge.support.MutableClock;
import com.paybridge.support.RecordingNotifier;
import com.paybridge.support.TestSupportConfiguration;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * SR-06 and SR-17: another tenant's objects are not found and the attempt is logged; row-level
 * security holds even when no service filter exists; the runtime role owns nothing, cannot bypass
 * row-level security and cannot rewrite the audit log.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, TestSupportConfiguration.class})
@ExtendWith(OutputCaptureExtension.class)
class TenantIsolationTests {

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private InvitationService invitations;

    @Autowired
    private RecordingNotifier notifier;

    @Autowired
    private MutableClock clock;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private Accounts accounts;

    @BeforeEach
    void setUp() {
        accounts = new Accounts(port, invitations, notifier, clock);
    }

    @Test
    void anotherMerchantsUsersAreNotFoundAndTheAttemptIsLogged(CapturedOutput output) {
        UUID merchantA = Accounts.merchant();
        UUID merchantB = Accounts.merchant();
        TestUser ownerA = accounts.enrol(Role.MERCHANT_OWNER, merchantA);
        TestUser operatorB = accounts.enrol(Role.MERCHANT_OPERATOR, merchantB);
        UUID operatorBId = Accounts.userId(operatorB.email());
        ApiClient a = accounts.login(ownerA);
        accounts.stepUp(a, ownerA);

        assertThat(a.put("/api/users/" + operatorBId + "/role", ApiClient.json("role", "AUDITOR")).statusCode()).isEqualTo(404);
        assertThat(a.delete("/api/users/" + operatorBId).statusCode()).isEqualTo(404);
        assertThat(a.post("/api/users/" + operatorBId + "/mfa-reset", "{}").statusCode()).isEqualTo(404);
        assertThat(a.get("/api/users").body()).doesNotContain(operatorB.email());
        assertThat(JsonPath.<String>read(a.get("/api/merchant").body(), "$.id")).isEqualTo(merchantA.toString());
        assertThat(output.getOut()).contains("object_not_found").contains(operatorBId.toString());

        // Nothing happened to the other merchant's user.
        assertThat(accounts.login(operatorB).get("/api/auth/me").body()).contains("MERCHANT_OPERATOR");
    }

    @Test
    void rowLevelSecurityHidesOtherTenantsWithoutAnyServiceFilter() {
        UUID merchantA = Accounts.merchant();
        UUID merchantB = Accounts.merchant();
        TransactionTemplate tx = new TransactionTemplate(transactionManager);

        Long otherVisible = TenantContext.runAs(merchantA, () -> tx.execute(status ->
            jdbc.sql("SELECT count(*) FROM merchants WHERE id = :id").param("id", merchantB).query(Long.class).single()));
        Long allVisible = TenantContext.runAs(merchantA, () -> tx.execute(status ->
            jdbc.sql("SELECT count(*) FROM merchants").query(Long.class).single()));
        Long noTenant = tx.execute(status -> jdbc.sql("SELECT count(*) FROM merchants").query(Long.class).single());
        Integer updated = TenantContext.runAs(merchantA, () -> tx.execute(status ->
            jdbc.sql("UPDATE merchants SET name = 'Hijacked' WHERE id = :id").param("id", merchantB).update()));

        assertThat(otherVisible).isZero();
        assertThat(allVisible).isEqualTo(1);
        assertThat(noTenant).as("no tenant means no rows (fail secure)").isZero();
        assertThat(updated).isZero();
    }

    @Test
    void auditEntriesAreVisibleOnlyToTheirTenant() {
        UUID merchantA = Accounts.merchant();
        UUID merchantB = Accounts.merchant();
        TestUser ownerB = accounts.enrol(Role.MERCHANT_OWNER, merchantB);
        ApiClient b = accounts.login(ownerB);
        assertThat(b.post("/api/users/invitations", ApiClient.json("email", Accounts.uniqueEmail(), "role", "AUDITOR"))
            .statusCode()).isEqualTo(202);
        TransactionTemplate tx = new TransactionTemplate(transactionManager);

        Long seenByA = TenantContext.runAs(merchantA, () -> tx.execute(status ->
            jdbc.sql("SELECT count(*) FROM audit_log WHERE merchant_id = :id").param("id", merchantB).query(Long.class).single()));
        Long seenByB = TenantContext.runAs(merchantB, () -> tx.execute(status ->
            jdbc.sql("SELECT count(*) FROM audit_log WHERE merchant_id = :id").param("id", merchantB).query(Long.class).single()));

        assertThat(seenByA).isZero();
        assertThat(seenByB).isEqualTo(1);
    }

    @Test
    void runtimeRoleOwnsNoTablesAndCannotBypassRowLevelSecurity() {
        Boolean bypass = jdbc.sql("SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = current_user")
            .query(Boolean.class).single();
        Long owned = jdbc.sql("SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner = current_user")
            .query(Long.class).single();
        assertThat(bypass).isFalse();
        assertThat(owned).isZero();
    }

    @Test
    void runtimeRoleCannotInsertUpdateOrDeleteAuditRows() {
        assertThatThrownBy(() -> jdbc.sql("UPDATE audit_log SET action = 'rewritten'").update())
            .isInstanceOf(DataAccessException.class).hasStackTraceContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_log").update())
            .isInstanceOf(DataAccessException.class).hasStackTraceContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("""
                INSERT INTO audit_log (occurred_at, actor, actor_role, action, target_type, target_id, details, prev_hash, hash)
                VALUES (now(), 'x', 'x', 'forged', 'x', 'x', '{}', 'x', 'x')
                """).update())
            .isInstanceOf(DataAccessException.class).hasStackTraceContaining("permission denied");
    }

    @Test
    void auditEntriesCannotBeWrittenForAnotherTenant() {
        UUID merchantA = Accounts.merchant();
        UUID merchantB = Accounts.merchant();
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        assertThatThrownBy(() -> TenantContext.runAs(merchantA, () -> tx.execute(status -> jdbc.sql(
                "SELECT audit_append(:other, 'x', 'x', 'forged', 'x', 'x', '{}'::jsonb)")
            .param("other", merchantB).query(Long.class).single())))
            .isInstanceOf(DataAccessException.class).hasStackTraceContaining("does not match");
    }

    @Test
    void editingAnyAuditRowBreaksTheHashChain() {
        ApiClient admin = accounts.login(accounts.enrol(Role.PLATFORM_ADMIN, null));
        UUID merchant = Accounts.merchant();
        ApiClient owner = accounts.login(accounts.enrol(Role.MERCHANT_OWNER, merchant));
        owner.post("/api/users/invitations", ApiClient.json("email", Accounts.uniqueEmail(), "role", "AUDITOR"));
        assertThat(admin.get("/api/audit/verify").body()).contains("\"intact\":true");

        JdbcClient asOwner = TestcontainersConfiguration.ownerJdbc();
        Long seq = asOwner.sql("SELECT max(seq) FROM audit_log WHERE merchant_id = :m").param("m", merchant)
            .query(Long.class).single();
        String original = asOwner.sql("SELECT details::text FROM audit_log WHERE seq = :seq").param("seq", seq)
            .query(String.class).single();
        try {
            asOwner.sql("UPDATE audit_log SET details = '{\"role\":\"MERCHANT_OWNER\"}' WHERE seq = :seq")
                .param("seq", seq).update();
            String verdict = admin.get("/api/audit/verify").body();
            assertThat(verdict).contains("\"intact\":false").contains("\"firstBrokenSeq\":" + seq);
        } finally {
            asOwner.sql("UPDATE audit_log SET details = CAST(:original AS jsonb) WHERE seq = :seq")
                .param("original", original).param("seq", seq).update();
        }
        assertThat(admin.get("/api/audit/verify").body()).contains("\"intact\":true");
    }
}
