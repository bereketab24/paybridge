import org.cyclonedx.gradle.CyclonedxDirectTask
import org.cyclonedx.model.Component

plugins {
    java
    alias(libs.plugins.spring.boot)
    alias(libs.plugins.cyclonedx)
}

group = "com.paybridge"
version = "0.1.0-SNAPSHOT"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

// SR-21: every resolvable configuration is pinned by gradle.lockfile.
dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    implementation(platform(libs.spring.boot.bom))
    implementation(platform(libs.spring.modulith.bom))

    implementation(libs.spring.boot.starter.webmvc)
    implementation(libs.spring.boot.starter.security)
    implementation(libs.spring.boot.starter.validation)
    implementation(libs.spring.boot.starter.actuator)
    implementation(libs.spring.boot.starter.jdbc)
    implementation(libs.spring.boot.starter.session.jdbc)
    implementation(libs.spring.boot.starter.mail)
    implementation(libs.spring.boot.starter.liquibase)
    implementation(libs.spring.modulith.starter.core)
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.stripe.java)
    // stripe-java's model classes carry Gson annotations but declare Gson as runtime-only, so javac warns
    // (and -Werror fails) when it reads them. Gson is already on the runtime classpath at this version.
    compileOnly(libs.gson) { isTransitive = false }
    runtimeOnly(libs.postgresql)

    testImplementation(libs.spring.boot.starter.test)
    testImplementation(libs.spring.boot.starter.webmvc.test)
    testImplementation(libs.spring.boot.starter.security.test)
    testImplementation(libs.spring.boot.testcontainers)
    testImplementation(libs.testcontainers.postgresql)
    testImplementation(libs.testcontainers.junit.jupiter)
    testImplementation(libs.spring.modulith.starter.test)
    testImplementation(libs.jqwik)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror", "-parameters"))
}

tasks.test {
    useJUnitPlatform()
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showStandardStreams = providers.environmentVariable("CI").isPresent
    }
}

// The executable jar is the only artifact that ships; the plain jar is not needed.
tasks.jar {
    enabled = false
}

tasks.bootJar {
    archiveFileName = "paybridge-backend.jar"
}

// SR-21: the SBOM describes what ships, so only the runtime classpath is included.
tasks.named<CyclonedxDirectTask>("cyclonedxDirectBom") {
    includeConfigs = listOf("runtimeClasspath")
    projectType = Component.Type.APPLICATION
    includeLicenseText = false
}

// Writes gradle.lockfile for every resolvable configuration:
//   ./gradlew resolveAndLockAll --write-locks
tasks.register("resolveAndLockAll") {
    notCompatibleWithConfigurationCache("Resolves configurations at execution time")
    doFirst {
        require(gradle.startParameter.isWriteDependencyLocks) {
            "$path must be run with the --write-locks flag"
        }
    }
    doLast {
        configurations.filter { it.isCanBeResolved }.forEach { it.resolve() }
    }
}
