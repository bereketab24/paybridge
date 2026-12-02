package com.paybridge.identity;

import com.paybridge.platform.Role;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * Users table access. Every statement is parameterized (SR-14). Lockout timing uses the database
 * clock, so application and database never disagree about whether a lock has expired.
 */
@Repository
class UserRepository {

    static final int MAX_FAILED_LOGINS = 5;

    private static final String COLUMNS = """
        id, email, password_hash, totp_secret, last_totp_step, role, merchant_id,
        status = 'ACTIVE' AS active,
        (locked_until IS NOT NULL AND locked_until > now()) AS locked
        """;

    private final JdbcClient jdbc;

    UserRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    Optional<UserAccount> findByEmail(String email) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM users WHERE lower(email) = lower(:email)")
            .param("email", email).query(UserRepository::map).optional();
    }

    Optional<UserAccount> findById(UUID id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM users WHERE id = :id")
            .param("id", id).query(UserRepository::map).optional();
    }

    boolean emailExists(String email) {
        return jdbc.sql("SELECT count(*) FROM users WHERE lower(email) = lower(:email)")
            .param("email", email).query(Long.class).single() > 0;
    }

    boolean platformAdminExists() {
        return jdbc.sql("SELECT count(*) FROM users WHERE role = 'PLATFORM_ADMIN'").query(Long.class).single() > 0;
    }

    void insert(UUID id, String email, String passwordHash, String totpSecret, long lastTotpStep, Role role,
                UUID merchantId) {
        jdbc.sql("""
                INSERT INTO users (id, email, password_hash, totp_secret, last_totp_step, role, merchant_id)
                VALUES (:id, :email, :passwordHash, :totpSecret, :lastTotpStep, :role, :merchantId)
                """)
            .param("id", id).param("email", email).param("passwordHash", passwordHash)
            .param("totpSecret", totpSecret).param("lastTotpStep", lastTotpStep)
            .param("role", role.name()).param("merchantId", merchantId, Types.OTHER)
            .update();
    }

    /**
     * Counts a failed password or TOTP attempt and locks the account for 15 minutes on the fifth
     * consecutive failure (SR-03). Atomic, so concurrent attempts cannot skip the lock.
     *
     * @return true when this failure locked the account
     */
    boolean recordFailure(UUID id) {
        return jdbc.sql("""
                UPDATE users
                SET failed_logins = failed_logins + 1,
                    locked_until = CASE WHEN failed_logins + 1 >= :max
                                        THEN now() + interval '15 minutes' ELSE locked_until END
                WHERE id = :id
                RETURNING failed_logins >= :max
                """)
            .param("id", id).param("max", MAX_FAILED_LOGINS).query(Boolean.class).single();
    }

    void resetFailures(UUID id) {
        jdbc.sql("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = :id").param("id", id).update();
    }

    /**
     * Records a TOTP step as used. Only a later step succeeds, so a replayed code fails even when two
     * requests race (SR-02).
     */
    boolean consumeTotpStep(UUID id, long step) {
        return jdbc.sql("UPDATE users SET last_totp_step = :step WHERE id = :id AND last_totp_step < :step")
            .param("id", id).param("step", step).update() == 1;
    }

    void updatePassword(UUID id, String passwordHash) {
        jdbc.sql("UPDATE users SET password_hash = :hash, failed_logins = 0, locked_until = NULL WHERE id = :id")
            .param("id", id).param("hash", passwordHash).update();
    }

    private static UserAccount map(ResultSet rs, int row) throws SQLException {
        return new UserAccount(
            rs.getObject("id", UUID.class),
            rs.getString("email"),
            rs.getString("password_hash"),
            rs.getString("totp_secret"),
            rs.getLong("last_totp_step"),
            Role.valueOf(rs.getString("role")),
            rs.getObject("merchant_id", UUID.class),
            rs.getBoolean("active"),
            rs.getBoolean("locked"));
    }
}
