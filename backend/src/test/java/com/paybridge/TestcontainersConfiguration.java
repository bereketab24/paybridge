package com.paybridge;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * One PostgreSQL 18 container for the whole test run. Liquibase migrates as the container's owner
 * role; the application connects as {@code paybridge_app}, exactly as in production, so tests see the
 * real grants and row-level security.
 */
@TestConfiguration(proxyBeanMethods = false)
public class TestcontainersConfiguration {

    static final String APP_USER = "paybridge_app";
    static final String APP_PASSWORD = "app-test-only";

    private static final PostgreSQLContainer POSTGRES = start();

    private static PostgreSQLContainer start() {
        PostgreSQLContainer container = new PostgreSQLContainer(DockerImageName.parse("postgres:18-alpine"))
            .withInitScript("db/test-roles.sql");
        container.start();
        return container;
    }

    @Bean
    DynamicPropertyRegistrar postgresProperties() {
        return registry -> {
            registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
            registry.add("spring.datasource.username", () -> APP_USER);
            registry.add("spring.datasource.password", () -> APP_PASSWORD);
            registry.add("spring.liquibase.url", POSTGRES::getJdbcUrl);
            registry.add("spring.liquibase.user", POSTGRES::getUsername);
            registry.add("spring.liquibase.password", POSTGRES::getPassword);
        };
    }
}
