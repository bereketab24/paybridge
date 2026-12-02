package com.paybridge.identity;

import javax.sql.DataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.session.jdbc.config.annotation.SpringSessionTransactionManager;
import org.springframework.transaction.PlatformTransactionManager;

/**
 * Gives the session store a plain transaction manager.
 *
 * <p>The application's tenant-aware manager reads the current user to set the database tenant, and
 * Spring Security loads the current user lazily from the session. If the session store used that
 * manager too, loading a session would start a transaction that loads the session again, recursing
 * until the connection pool ran dry. Session tables are outside row-level security, so they need no
 * tenant.
 */
@Configuration(proxyBeanMethods = false)
class SessionStoreConfiguration {

    @Bean
    @SpringSessionTransactionManager
    PlatformTransactionManager sessionTransactionManager(DataSource dataSource) {
        return new JdbcTransactionManager(dataSource);
    }
}
