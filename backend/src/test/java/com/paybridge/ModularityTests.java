package com.paybridge;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;
import org.springframework.modulith.docs.Documenter;

/**
 * D1: fails the build when any module reaches into another module's internals.
 * Also writes module diagrams to build/spring-modulith-docs for the architecture documentation.
 */
class ModularityTests {

    private static final ApplicationModules MODULES = ApplicationModules.of(PayBridgeApplication.class);

    @Test
    void moduleBoundariesAreRespected() {
        MODULES.verify();
    }

    @Test
    void writesModuleDocumentation() {
        new Documenter(MODULES).writeDocumentation();
    }
}
