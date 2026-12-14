# DII dual identity authority launch contract

**Decision:** DII launches with both delegated identity and first-party Metadusk identity authority as supported operating models of one platform. Neither is deferred in favour of the other.

## 1. Product model

DII has two independent dimensions which must not be conflated:

- **Identity authority:** who owns the user identity and account lifecycle.
- **Persistence/deployment mode:** where the selected authority stores durable state.

The customer-facing identity authority choices are:

| Authority | Account and credential owner | DII responsibility |
|---|---|---|
| Delegated identity | Customer's existing OIDC/OAuth identity provider or approved customer-owned credential provider | Provider integration, protocol endpoints, tenant isolation, token/session validation and configured metadata/security services |
| First-party DII authority | Metadusk Identity | Identity registration and lifecycle, password authentication, email verification, MFA, recovery, sessions, applications, organisations, OAuth/OIDC and federation |

The existing three deployment/persistence choices remain a separate axis:

1. DII standalone, database-free, with explicitly limited/non-durable capabilities.
2. Customer-owned PostgreSQL, using DII-bundled drivers/adapters and customer-controlled schema/migrations.
3. Metadusk MIS persistence only after MIS release and independent qualification.

MIS is not a launch dependency. A customer-owned database is not Metadusk-owned. No mode may silently substitute volatile memory for durable account, session, OAuth, revocation, MFA or rate-limit state.

## 2. Delegated identity launch

The existing `delegated-production` runtime is the delegated authority profile. It must retain strict OIDC/provider conformance, tenant binding, durable metadata/OAuth state, managed signing, distributed rate limiting, health checks, HTTPS, immutable artifacts and fail-closed startup.

Customer PostgreSQL support is bundled as optional DII adapters where the customer selects that installation mode. A customer must not have to build and operate a separate metadata API or rate-limiter service merely to use DII. External HTTP services remain explicit optional integrations, not universal prerequisites.

Delegated identity lifecycle remains with the customer provider. DII must not create Metadusk-owned shadow accounts or silently assume password, MFA, recovery or deletion authority.

## 3. First-party DII authority launch

The first-party authority is a core launch capability, not an unrelated future product. It owns registration and identity lifecycle, password authentication, email verification, MFA/TOTP and recovery, sessions, account status, application/organisation identity, OAuth/OIDC state, token revocation and audit events.

The existing first-party PostgreSQL implementation and customer-owned PostgreSQL mode are useful foundations. However, current production startup only accepts `delegated-production` and `standalone`; first-party authority is currently validated as a staging profile. Therefore first-party production is not launch-ready until a dedicated release-gated production profile is implemented and tested.

Required first-party production profile:
- Explicit `IDENTITY_RUNTIME_PROFILE=first-party-production`, `IDENTITY_AUTHORITY=metadusk`, `IDENTITY_PERSISTENCE=postgres`.
- Customer-owned PostgreSQL is the supported initial durable authority for customer installations: `IDENTITY_DATABASE_OWNER=customer`, `IDENTITY_CUSTOMER_DATABASE_URL`, `IDENTITY_AUTO_MIGRATE=false`. The customer applies the published, versioned migration bundle; DII verifies the complete schema/checksum set read-only and never runs customer migrations.
- Require least-privilege database-role verification, TLS certificate and hostname verification, supported PostgreSQL version, durable backups/restore and tested upgrade/rollback.
- Require managed Ed25519 signing keys, distributed account-security rate limiting, first-party MFA encryption key custody and a health-checked email delivery provider. These must be bundled adapters or supported Metadusk-managed integrations; do not make customers build separate metadata APIs or rate-limit services.
- Require durable, atomic cross-instance behaviour for session revocation, password-reset invalidation, single-use verification/recovery tokens, TOTP replay prevention, OAuth code redemption/refresh rotation, tenant isolation and deletion.
- Require production release approval and release ID, protected secrets, non-root runtime, private origin, readiness checks and graceful shutdown.
- Do not allow first-party production to start in memory mode or use a local ephemeral signing key, process-local rate limiter, or development/staging database configuration.

A first-party installation using DII-bundled customer-PostgreSQL adapters is still customer-owned data infrastructure. A future MIS adapter may be added only after its contract is qualified and MIS is released.

## 4. Shared platform requirements

Both authorities use one DII product and must share:
- Tenant-scoped authorisation and strict tenant isolation.
- Consistent organisation/application model and administration boundaries.
- Versioned APIs and SDKs, stable error semantics and health/readiness contracts.
- Structured, privacy-minimised audit events with no passwords, bearer tokens, MFA codes, secrets or credential hashes in logs.
- Security controls: rate limiting, abuse protection, session revocation, key rotation, secure cookies/transport, CSRF protections where applicable, and dependency/security scanning.
- Clear per-mode capability discovery. A disabled or unsupported capability must be reported explicitly, never simulated.

The authority selector must not be treated as a persistence selector. For example, first-party authority can use customer-owned PostgreSQL; delegated authority can use a customer OIDC provider with DII-bundled PostgreSQL protocol state.

## 5. Launch sequence and gates

### Gate A — shared platform acceptance
- Exact-head CI and integration suites green.
- Independent security/code review, no unresolved Critical/High findings.
- API/SDK contracts and tenant-isolation tests accepted.
- Privacy, retention, deletion and incident-response ownership accepted.

### Gate B — delegated production
- Exact delegated production profile and all required adapters qualified against approved synthetic/customer test providers.
- Immutable image published and deployed only after explicit release approval.
- Dedicated DII tunnel/origin readiness and end-to-end OIDC, signing, metadata, revocation and rate-limit checks.
- Controlled delegated pilot with explicit customer consent and rollback.

### Gate C — first-party production
- Implement and test the separate first-party production preflight/startup profile.
- Qualify customer-owned PostgreSQL role grants, migrations, TLS, backup/restore and rollback.
- Run real PostgreSQL integration/concurrency tests for MFA, recovery, sessions, password reset, email verification, OAuth/OIDC and deletion.
- Qualify managed signing, email delivery and distributed rate limiting end-to-end.
- Deploy a separate first-party pilot tenant only after explicit approval; verify signup, login, MFA, recovery, session revocation and tenant isolation.

### Gate D — general availability
- Both Gate B and Gate C accepted.
- Operations SLOs, alerting, incident response, on-call ownership, disaster recovery and support documentation ready.
- Pricing, billing and commercial entitlement authority separately approved. Plan selection alone never grants paid entitlements.
- Controlled launch authorization is explicit.

## 6. Current verified gaps

At the 2026-12-14 source review:
- Delegated production profile exists and all six workflows passed at PR #229 head `56a16481c611c5e902d07001cdda7dc7e68e5ecc`.
- The PR is still open/unmerged. A fresh independent exact-head review and merge authorization remain outstanding.
- First-party authority has PostgreSQL implementation and customer-owned database configuration, but no dedicated first-party production runtime profile. Production startup rejects it today.
- First-party customer-PostgreSQL qualification remains incomplete for production (version/least-privilege/TLS/backup/restore/upgrade/rollback and end-to-end account-security/provider checks).
- The live production DII ECR repository has zero images, provider-config secret is absent and dedicated DII tunnel is inactive. No DII production release is deployed.
- Shared Cloudflare Worker, DII/MTS service bindings and MTS production runtime must remain unchanged unless separately approved.
- Commercial billing/entitlements remain design-only and are not a reason to fake paid-plan enforcement.

## 7. Change control

This contract records the owner's decision to launch both authority models. It does not authorize merging, publishing images, changing AWS/Cloudflare resources, creating secrets, activating providers, connecting customer databases, enabling routes or processing live identity data. Each production change still requires explicit release approval.
