# PayBridge

PayBridge is a multi-merchant payment platform built on Stripe Connect (test mode only). It is the course project for Secure Software Development: the application is the vehicle, and the evidence that security was engineered into every lifecycle phase is the deliverable.

## Architecture

A Spring Boot modular monolith (Spring Modulith) behind an nginx TLS proxy, with PostgreSQL as the only data store.

| Module | Responsibility |
| --- | --- |
| `identity` | Authentication, sessions, MFA, API keys, central authorization policy |
| `merchants` | Onboarding, connected accounts, payout details |
| `payments` | Payment records and Stripe Checkout Sessions |
| `webhooks` | Stripe signature verification, deduplication, dispatch |
| `refunds` | Maker-checker approval and concurrency-safe refunds |
| `audit` | Append-only, hash-chained audit log |

Module boundaries are enforced by `ModularityTests`, which fails the build on any illegal dependency.

## Stack

Java 21, Gradle (Kotlin DSL), Spring Boot 4.2, Spring Security, Spring Modulith 2.2, PostgreSQL 18, Liquibase, React and TypeScript on Vite with TanStack Query, Docker Compose, GitHub Actions.

## Security controls in the build

| Control | Where |
| --- | --- |
| Pinned dependency versions | `gradle/libs.versions.toml`, `gradle.lockfile`, `frontend/package-lock.json` |
| Artifact checksum verification | `gradle/verification-metadata.xml` |
| Gradle wrapper integrity | `distributionSha256Sum` and wrapper validation in CI |
| Secret scanning | gitleaks in CI over full history |
| SAST | Semgrep (Java, TypeScript, React, secrets rulesets) |
| SCA | Trivy over lockfiles; `npm audit` |
| Container and config scanning | Trivy image and config scans |
| SBOM | CycloneDX, published as a CI artifact |
| Pipeline hardening | Actions pinned by commit SHA, read-only token by default, no secrets in pull request runs |
| Branch protection | `main` accepts only pull requests with all checks green |

## Running locally

Requirements: JDK 21, Node 22, Docker, and [mkcert](https://github.com/FiloSottile/mkcert) for a locally trusted certificate.

```sh
cp .env.example .env            # fill in the passwords; .env is git-ignored
./gradlew :backend:bootJar
(cd frontend && npm ci && npm run build)
mkdir -p deploy/nginx/certs
mkcert -cert-file deploy/nginx/certs/cert.pem -key-file deploy/nginx/certs/key.pem localhost
docker compose up --build
```

Open https://localhost. The `migrate` container applies database migrations with the schema owner role and exits; the application itself only ever connects with the restricted runtime role.

## Tests

```sh
./gradlew build                 # unit, module boundary and security tests (needs Docker for Testcontainers)
(cd frontend && npm run build)  # type check and production build
```

## Dependency locks

Lockfiles and checksum metadata are generated on a clean CI runner. Run the **Refresh dependency locks** workflow from the Actions tab; it pushes the result to a `chore/dependency-locks-*` branch for review.
