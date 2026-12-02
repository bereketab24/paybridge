package com.paybridge.platform;

import java.io.Serial;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import javax.sql.DataSource;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.TransactionDefinition;

/**
 * Starts every transaction by writing the tenant into transaction-local PostgreSQL settings, which the
 * row-level security policies read (SR-06, D4).
 *
 * <p>{@code set_config(..., true)} is the parameterized form of {@code SET LOCAL}: the value ends with
 * the transaction, so a pooled connection can never carry one tenant into the next request. Work
 * outside a transaction has no tenant at all, and the policies then return no rows (fail secure).
 *
 * <p>Resolving the tenant can load the security context from the session store, so the session store
 * must never use this manager; it has its own (identity's {@code SessionStoreConfiguration}).
 */
public class TenantAwareTransactionManager extends JdbcTransactionManager {

    @Serial
    private static final long serialVersionUID = 1L;

    public TenantAwareTransactionManager(DataSource dataSource) {
        super(dataSource);
    }

    @Override
    protected void prepareTransactionalConnection(Connection connection, TransactionDefinition definition)
            throws SQLException {
        super.prepareTransactionalConnection(connection, definition);
        String tenant = TenantContext.currentTenant().map(Object::toString).orElse("");
        String admin = TenantContext.isPlatformAdmin() ? "on" : "off";
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT set_config('app.tenant_id', ?, true), set_config('app.platform_admin', ?, true)")) {
            statement.setString(1, tenant);
            statement.setString(2, admin);
            statement.execute();
        }
    }
}
