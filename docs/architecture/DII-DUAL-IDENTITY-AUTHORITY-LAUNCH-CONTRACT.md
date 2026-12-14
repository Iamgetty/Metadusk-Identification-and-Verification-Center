# DII core architecture and launch contract

**Decision:** DII is built and launched as one platform with three core workstreams: delegated identity, first-party identity, and MIS persistence. These are the governing architecture pillars. Do not collapse them into database deployment options or treat one as a replacement for another.

## 1. The three DII pillars

### 1.1 Delegated identity

DII integrates with a customer's existing identity authority or approved identity provider. The customer remains the authority for its users' accounts and identity lifecycle. DII supplies the integration, protocol endpoints, tenant isolation, token/session validation, and configured metadata/security services.

### 1.2 First-party identity

DII is also an identity authority in its own right for Metadusk. Metadusk owns registration and identity lifecycle, password authentication, email verification, MFA and recovery, sessions, account status, applications, organisations, OAuth/OIDC state, revocation and audit events. This is a core DII capability, not a deferred or unrelated product.

### 1.3 MIS persistence

Metadusk MIS is DII's integrated persistence layer. The DII–MIS integration is a first-class workstream with its own contracts, adapters, data ownership, security boundaries, qualification and release gates. MIS persistence must not be represented as a customer database, and DII must not claim MIS is available until MIS itself is released and the integration is qualified.

## 2. Persistence choices and ownership

Persistence is a separate concern from identity authority. The three DII pillars above are not three database options. DII must preserve these supported persistence arrangements:

1. **Database-free DII:** DII can operate without a database for capabilities that do not require durable storage. The service must clearly declare capability limitations; it must never pretend volatile process memory is durable.
2. **Customer-owned database:** A customer may connect its own database when it wants DII to use customer-controlled persistence. The customer owns the database, credentials, schema application, backups, retention, access policies and availability. DII supplies supported adapters and versioned schema contracts. TradeMate is the first customer integration and uses this arrangement with its existing PostgreSQL database.
3. **MIS persistence:** DII can use Metadusk MIS as its persistence layer when the MIS integration is implemented, released and qualified. MIS is not a prerequisite for delegated identity or first-party identity to exist as DII capabilities.

Both delegated identity and first-party identity must be designed against the persistence boundary rather than hard-coded to one storage owner. For example, TradeMate's delegated identity integration uses TradeMate-owned PostgreSQL; Metadusk's first-party identity uses its separately governed persistence configuration; MIS persistence is the integrated Metadusk option.

No mode may silently substitute volatile memory for durable account, session, OAuth, revocation, MFA or rate-limit state. A capability that requires durable state must either use the explicitly configured persistence provider or fail safely. Customer migrations are customer-applied; DII verifies schema and compatibility read-only and never runs customer migrations automatically.

## 3. TradeMate — first delegated-identity customer

TradeMate is DII's first customer integration and demonstrates the customer-owned database arrangement:

- TradeMate connects its existing PostgreSQL database to DII through the supported customer database/provider contracts.
- TradeMate retains ownership and control of its database, user records and delegated account lifecycle.
- DII supplies identity infrastructure and protocol/security services; it does not create shadow Metadusk accounts or take over TradeMate password, MFA, recovery or deletion authority.
- TradeMate's database is not the database for Metadusk first-party identities and is not a universal DII dependency.
- This integration does not require MIS. MIS persistence remains its own DII workstream.

## 4. Delegated identity launch

The existing `delegated-production` runtime is the delegated authority profile. It must retain strict OIDC/provider conformance, tenant binding, durable metadata/OAuth state, managed signing, distributed rate limiting, health checks, HTTPS, immutable artifacts and fail-closed startup.

Customer PostgreSQL support is bundled as optional DII adapters where the customer selects that installation mode. A customer must not have to build and operate a separate metadata API or rate-limiter service merely to use DII. External HTTP services remain explicit optional integrations, not universal prerequisites.

Delegated identity lifecycle remains with the customer provider. DII must not create Metadusk-owned shadow accounts or silently assume password, MFA, recovery or deletion authority.

## 5. First-party DII authority launch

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

## 6. Shared platform requirements

Both authorities use one DII product and must share:
- Tenant-scoped authorisation and strict tenant isolation.
- Consistent organisation/application model and administration boundaries.
- Versioned APIs and SDKs, stable error semantics and health/readiness contracts.
- Structured, privacy-minimised audit events with no passwords, bearer tokens, MFA codes, secrets or credential hashes in logs.
- Security controls: rate limiting, abuse protection, session revocation, key rotation, secure cookies/transport, CSRF protections where applicable, and dependency/security scanning.
- Clear per-mode capability discovery. A disabled or unsupported capability must be reported explicitly, never simulated.

The authority selector must not be treated as a persistence selector. For example, first-party authority can use customer-owned PostgreSQL; delegated authority can use a customer OIDC provider with DII-bundled PostgreSQL protocol state.

## 7. Launch sequence and gates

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

## 8. Current verified gaps — 2026-12-14

The implementation and production deployment are separate states. The following reflects the latest repository and live AWS/Cloudflare evidence:

- PR #229 is merged. Merge commit: `e9e74126c9a5b328f7afbcfc38ae568a4b711899`.
- The latest main documentation commit `6f0a281e54c8bbb1d1e0c5832e9c502bafc775ce` has a successful exact-commit Verification Platform CI run `49345756904`; its Identity Core, PostgreSQL integration, first-party Compose validation, SDK, secret/dependency/SBOM and release-gate jobs passed. This is automated CI evidence, not production deployment evidence.
- The dedicated DII EC2 host is running in its own VPC and the DII VPC has zero NAT gateways. The separate MTS VPC and MTS Cloudflare service/binding remain out of scope and unchanged.
- The DII production ECR repository currently contains zero images. No DII production application container is deployed.
- The dedicated DII production tunnel exists but is inactive. The DII Worker service still targets the old shared tunnel; it must not be switched until the DII origin is healthy. MTS routing must remain unchanged.
- **Delegated identity / TradeMate:** TradeMate staging PostgreSQL is available and reachable from the DII host. The restricted-role TLS login, schema/checksum/RLS checks and synthetic account-security qualification have not yet been completed. TradeMate remains the first delegated customer and owns its database and account lifecycle.
- **First-party identity:** the dedicated first-party production runtime profile, separate KMS signing role and active/next Ed25519 keys are implemented/provisioned. A separate first-party PostgreSQL database and restricted credentials are still missing. The attempted private RDS creation was rejected by the AWS account's Free Tier backup-retention restriction. Do not reuse TradeMate's database or weaken backup protection to bypass the restriction.
- **MIS persistence:** the versioned DII↔MIS integration contract exists, but the adapter and production-equivalent MIS conformance are not yet implemented/qualified. MIS remains a first-class DII workstream, not a prerequisite for database-free DII or customer-database deployments.
- The old shared VPC cannot be retired while TradeMate's RDS peering route and the MTS service still depend on it. Do not touch MTS to accelerate DII launch.

**Launch disposition:** DII is not yet live. A complete production launch of both identity authorities is blocked by the empty ECR repository, inactive dedicated DII tunnel, incomplete TradeMate database qualification, and missing separate first-party PostgreSQL. MIS-backed persistence is not production-ready until its adapter and qualification are complete.

## 9. Change control

This contract records the owner's decision to launch both authority models. It does not authorize merging, publishing images, changing AWS/Cloudflare resources, creating secrets, activating providers, connecting customer databases, enabling routes or processing live identity data. Each production change still requires explicit release approval.
