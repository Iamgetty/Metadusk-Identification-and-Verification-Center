# Identity Core implementation documentation

This folder contains implementation-specific API and operating notes for `apps/identity-core`. Cross-service architecture and current launch decisions live in the repository-level [documentation index](../../../docs/README.md).

## Runtime and identity lifecycle

- [Account security lifecycle](ACCOUNT-SECURITY-LIFECYCLE.md)
- [DII account lifecycle](DII-ACCOUNT-LIFECYCLE-130.md)
- [Account deletion API](ACCOUNT-DELETION-API.md)
- [Account deletion retention decisions](ACCOUNT-DELETION-RETENTION-DECISIONS.md)

## Authentication and federation

- [MAS credential ownership boundary](MAS-CREDENTIAL-OWNERSHIP-BOUNDARY.md)
- [OIDC consent lifecycle](OIDC-CONSENT-LIFECYCLE.md)
- [OIDC refresh-token rotation](OIDC-REFRESH-TOKEN-ROTATION.md)
- [Service identity OAuth](SERVICE-IDENTITY-OAUTH.md)

## DII State Authority implementation

- `src/dii-identity-state-authority-client.mjs` — typed, bounded client for the tenant-scoped State Authority contract.
- `src/dii-state-authority-identity-repository.mjs`, `src/dii-state-authority-organisation-registry.mjs`, `src/dii-state-authority-application-registry.mjs`, `src/dii-state-authority-service-identity-registry.mjs`, and `src/dii-state-authority-authorization-policy-registry.mjs` and `src/dii-state-authority-subject-reference-registry.mjs` — tenant-scoped durable identity, organisation, non-secret application/service-principal metadata, subject resolution and versioned organisation policy adapters.
- `src/dii-first-party-state-authority-runtime.mjs` — shared-client composition for durable identity, organisation, application metadata, service-identity metadata, subject-reference resolution and authorization policy providers with a combined fail-closed health check. `AuthorizationService` can enforce a configured durable policy with exact subject/permission matching, deny-overrides, default deny and no RBAC fallback. Main HTTP app composition remains pending the approved MAS runtime contract.
- `src/dii-state-authority-identity-runtime.mjs` and `src/dii-state-authority-organisation-runtime.mjs` — focused compatibility factories for tests and isolated provider qualification. MAS-to-DII credential-free registration and principal resolution use the separate authenticated registration service and the dedicated State Authority identity-state route. The main DII IdentityRepository `create()` and email-based authentication lookup remain fail-closed; they are not a local password-login fallback.
- `cloudflare/dii-state-authority-worker.mjs` — State Authority Worker implementation.
- `src/dii-state-authority-credentials.mjs` and `scripts/load-dii-state-authority-ssm-config.mjs` — protected SSM SecureString bootstrap and owner-only runtime token-file loading; no secret values are printed or placed in environment files.
- [Canonical DII launch path](../../../docs/launch/DII-CANONICAL-LAUNCH-PATH.md) — production composition and qualification sequence.

These adapters are not production-enabled merely because their source exists. The canonical launch path governs runtime wiring, live Worker rollout and qualification.

## Delivery and integration

- [Resend email relay](RESEND-EMAIL-RELAY.md)
- [TradeMate customer production integration](TRADEMATE-CUSTOMER-PRODUCTION.md)

## Historical qualification records

Files with dated or numbered qualification labels are retained as evidence snapshots. They are not current deployment instructions unless explicitly referenced by the canonical launch runbook.

## Code layout

- `src/` — runtime composition, domain services and provider adapters.
- `adapters/` — adapter contracts and implementations.
- `cloudflare/` — dedicated DII Worker source and qualification helpers.
- `aws/` — State Authority witness and signer infrastructure source.
- `contracts/` — versioned cross-service contracts.
- `migrations/` — customer-database schema migrations; never auto-apply to customer-owned databases.
- `scripts/` — operational and qualification utilities.
- `deploy/` — container and service deployment assets.
- `test/` — unit, integration, contract and runtime qualification tests.
