package com.paybridge;

import java.util.Arrays;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.liquibase.autoconfigure.LiquibaseAutoConfiguration;

/**
 * PayBridge: a multi-merchant payment platform built as a Spring Modulith modular monolith.
 * Each direct sub-package is an application module; module boundaries are verified in CI.
 */
@SpringBootApplication
public class PayBridgeApplication {

    public static void main(String[] args) {
        if (migrationRequested()) {
            // The one-shot migrate container starts only a DataSource and Liquibase with the owner role,
            // applies the changesets and exits. No web, session or security components ever see the
            // owner credentials, and the application container starts only after this exits cleanly.
            System.exit(SpringApplication.exit(new SpringApplication(Migration.class).run(args)));
        }
        SpringApplication.run(PayBridgeApplication.class, args);
    }

    private static boolean migrationRequested() {
        String profiles = System.getenv().getOrDefault("SPRING_PROFILES_ACTIVE", "");
        return Arrays.stream(profiles.split(",")).map(String::trim).anyMatch("migrate"::equals);
    }

    @ImportAutoConfiguration({DataSourceAutoConfiguration.class, LiquibaseAutoConfiguration.class})
    static final class Migration {
    }
}
