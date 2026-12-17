# DII and MTS Database Ownership and Operating Modes

**Status:** Owner-directed architecture contract for the unified DII/MTS PR consolidation  
**Effective:** 2026-12-06  
**Applies to:** DII (Digital Identity Infrastructure) and MTS (Metadusk Trust Services)

## 1. Purpose

This contract resolves inconsistent statements in historical pull requests and documentation. It is the architecture baseline for the unified PR. Historical PR descriptions, old roadmap statements, deployment examples and implementation choices do not override this contract.

## 2. DII: optional customer database, database-free operation supported

DII is not dependent on a Metadusk-owned database. DII must be capable of operating without a database.

A customer may optionally connect DII to a database that the customer owns and controls. That database remains the customer's resource and system of record for the data and operations delegated to it. This optional integration does not make a database a prerequisite for DII and does not authorize DII to provision, own or require a Metadusk database.

The architecture must preserve the following distinctions:

| Mode / component | Database requirement | Data ownership |
|---|---|---|
| DII database-free / delegated provider mode | No DII database required | Customer identity/provider systems remain authoritative for delegated identity, credential and session state |
| Optional customer-database integration | Optional; only when a customer elects it | Customer owns database, schema, credentials, data, access policy, backups, retention and availability |
| Development/test persistence adapter | Optional and explicitly selected | Test/development environment only; never silently becomes a production requirement |
| Metadusk-owned DII database | Not a default or mandatory dependency under this contract | Requires a separate, explicit architecture decision; no existing PR may assume approval |

The following are mandatory:

- A deployment with no customer database configured must remain a supported DII operating mode.
- Customer database connection settings and adapters must be opt-in. Their absence must not prevent database-free DII startup and supported operations.
- DII must not silently fall back from a failed customer provider to process-local state or a Metadusk database.
- No migration may be applied to a customer database automatically. Customer schema changes require explicit customer-controlled migration procedures and compatibility review.
- DII must not claim that process-local memory provides durable sessions, revocation, single-use redemption, or cross-instance consistency.
- The API and feature documentation must state which capabilities are available in database-free mode and which require a configured customer authority/provider.
- Database drivers must be isolated to the optional adapter/runtime dependency boundary where possible. A database driver in a lockfile does not by itself establish a required database, but the no-database profile must be testable without database connectivity or configuration.
- A customer-specific integration (including the planned post-launch TradeMate integration) is not a DII default, not a Metadusk database, and not permission to use another product's infrastructure.

## 3. DII state and capability contracts

For every capability that may need state, the implementation and documentation must identify:
1. the authoritative owner;
2. whether state is needed at all;
3. whether the selected mode is stateless, delegated, or backed by the customer's optional database;
4. consistency and concurrency guarantees;
5. expiry, revocation, replay and recovery behaviour;
6. failure behaviour when the authority is unavailable.

Do not invent an alternative storage layer to avoid calling something a database. Redis, KV, D1, DynamoDB, object storage, queues, local files and caches are not automatically acceptable substitutes. Any such dependency requires a separate explicit design decision.

Database-free does not mean every feature can promise durable state without an authority. If a capability cannot meet its security guarantees in a selected mode, document the limitation and fail safely rather than inventing persistence or claiming unsupported guarantees.

## 4. MTS: zero database and no retained verification state

MTS is independently database-free. It must not use SQL/NoSQL databases, ORMs, database drivers, or database-backed persistence.

MTS processes verification requests transiently. It must not retain customer identity records, credentials, sessions, MFA secrets, verification evidence, raw provider payloads, screening results or transaction payloads. Customers own durable verification attempts, correlation, audit, retention, deletion, appeals and final business decisions.

Do not add a database, cache, queue, object store, result store, retry ledger or other persistence layer to MTS. Parser isolation must fail closed when the production parser boundary is absent or insecure.

## 5. Documentation and implementation precedence

For this consolidation, precedence is:

1. This owner-directed contract and explicit owner decisions.
2. Current approved architecture and provider contracts once reconciled to this contract.
3. Current implementation and tests, which must be checked against the architecture.
4. Historical PRs, old release notes, stale branches and superseded documentation.

When a historical PR conflicts with this contract, preserve its useful work only after adapting it. Do not merge conflicting text or implementation simply to preserve a PR unchanged.

## 6. Required verification

The unified PR must include evidence that:

- DII starts and passes its supported database-free tests without a database URL, database service, migration execution or database connection.
- DII optional customer-database mode is separately tested using synthetic fixtures and a customer-controlled test database only where that integration is being retained.
- A missing optional database configuration does not cause database-free mode to fail.
- A configured but unavailable customer database fails safely for operations that require it; it does not silently fall back.
- No DII production profile makes a Metadusk-owned database mandatory by default.
- MTS manifests, lockfiles, runtime source and deployment artifacts remain database-free.
- No infrastructure, database, secrets, IAM, Cloudflare configuration, paid resource or production route is changed by the PR.

## 7. Change control

Any future proposal to make a database mandatory for DII, introduce a Metadusk-owned DII database, or add another persistence technology must be raised as a separate architecture decision and explicitly approved by the owner. It must not be smuggled into a feature PR, release gate, deployment template or CI requirement.

## 8. First-party DII implementation gap — verified 2026-12-07

The architecture above is the required target. The current first-party Metadusk authority implementation has not yet reached it. Do not interpret the database-free customer-provider tests as proof that first-party Metadusk account security is database-free.

Verified source behaviour on the unified integration branch:

- `apps/identity-core/src/index.mjs` rejects `IDENTITY_AUTHORITY=metadusk` unless `IDENTITY_PERSISTENCE=postgres` and `IDENTITY_AUTO_MIGRATE=true`.
- That same startup path calls `createPostgresPool()`, runs the Metadusk migration set, and constructs `createPostgresPersistence(pool)`.
- `apps/identity-core/src/first-party-account-security.mjs` requires a PostgreSQL pool. Its first-party password change/reset, email verification, TOTP enrollment and verification, recovery-code consumption, session revocation and MFA challenge operations execute SQL directly and rely on transactions, row locks, unique constraints and atomic updates.
- The first-party security service currently exposes 16 methods; its persistence dependency is not yet expressed as a replaceable, customer-owned storage contract.
- The database-free runtime test exercises the delegated/customer authority path. A separate regression test now confirms that first-party Metadusk authority fails closed rather than silently starting with incomplete in-memory security state.
- `EphemeralAccountSecurityStore` is a bounded process-local primitive. It is not wired into the first-party account-security service and is not a replacement for durable, atomic, multi-instance security state.

### Required implementation sequence

1. Keep the current first-party PostgreSQL mode explicitly gated; do not describe it as compliant with the database-ownership contract.
2. Define a versioned first-party authority/provider contract covering identity, session, account-security, OAuth/OIDC state, metadata, deletion and revocation operations. Specify atomicity, replay prevention, concurrency, expiry and recovery semantics for each operation.
3. Adapt the first-party account-security service to that contract rather than translating SQL calls into an unreviewed generic key/value store.
4. Permit a customer-owned PostgreSQL implementation only through an explicit opt-in adapter. The customer must own the database, schema, credentials, migrations, backups, retention and access policy. The runtime must not run Metadusk migrations against it.
5. Keep database-free mode available where the selected authority can meet the feature's guarantees. If a capability requires durable shared state and no compliant authority is configured, return an explicit unavailable/not-configured result or fail closed.
6. Add contract conformance tests for multi-instance single-use token consumption, TOTP replay protection, recovery-code one-time use, session revocation, password-reset invalidation, deletion lifecycle and OAuth token revocation before changing the staging profile.

### Release boundary

Until the adapter and conformance work above is complete, the live first-party staging PostgreSQL dependency remains a known architecture deviation. Do not remove its volume, stop its database, switch the runtime to memory, or claim first-party database-free readiness. Any staging migration to a compliant mode requires a separately reviewed cutover and verified rollback plan.

## 9. First-party account-security verification coverage — 2026-12-07

The PostgreSQL integration suite now exercises two independent first-party account-security service instances against the same disposable PostgreSQL database. It races both a fresh TOTP counter and a recovery code and requires exactly one successful consumer in each race. This supplements sequential replay checks, MFA secret encryption checks, recovery verifier storage checks, password-reset/session invalidation, email-verification single-use and global session revocation.

CI previously configured `IDENTITY_TEST_DATABASE_URL`, while the first-party account-security PostgreSQL integration test only recognized `IDENTITY_ACCOUNT_SECURITY_TEST_DATABASE_URL` or `TEST_DATABASE_URL`. That mismatch could silently skip the first-party account-security integration test. The verification workflow now supplies both the existing identity-test variable and the account-security-specific variable, pointing to the same disposable CI PostgreSQL service.

The test remains restricted to a database name clearly marked as test/testing and uses the CI-only PostgreSQL service. It must never be pointed at staging or production data. The CI run for the corrected workflow must complete successfully before treating the concurrent checks as verified.

### CI finding from the first enabled PostgreSQL run

Enabling the account-security-specific database URL caused the account-security PostgreSQL suite to run against the same disposable CI database as the general identity PostgreSQL suite. The first run exposed a test-order assumption in `postgres-integration.test.mjs`: it required its first call to `migrate()` to apply at least one migration. Since the other integration suite may have already applied the complete migration set, this assumption was invalid. The migration implementation uses a transaction-scoped advisory lock and checksum verification; the test now accepts either initial migration outcome and still requires the next migration call to be a no-op. This is a test concurrency correction, not a production migration change.

## 10. First-party DII with customer-owned PostgreSQL

The first-party Metadusk authority can now be configured to use a customer-owned PostgreSQL database without allowing the DII runtime to apply schema changes.

Required runtime configuration:

- `IDENTITY_AUTHORITY=metadusk`
- `IDENTITY_PERSISTENCE=postgres`
- `IDENTITY_DATABASE_OWNER=customer`
- `IDENTITY_AUTO_MIGRATE=false`
- `IDENTITY_CUSTOMER_DATABASE_URL` set to the customer-provisioned database connection
- Existing required managed signing-key and distributed account-security rate-limiter providers remain mandatory

In this mode the runtime connects only through the explicit customer database URL, verifies the complete local migration version/checksum set using a read-only query, and refuses startup for missing, unknown, or checksum-mismatched migrations. It does not create the migration table, execute migration SQL, or silently fall back to `DATABASE_URL`. The customer applies the published versioned migration bundle through its own database change-control process. For a private customer CA, set `IDENTITY_POSTGRES_SSL_CA` to the PEM-encoded CA certificate; remote database connections retain certificate-chain and hostname verification (`rejectUnauthorized: true`). The only TLS-disabled cases remain loopback development and the explicitly isolated staging service. The runtime does not accept a switch to disable TLS for a remote customer database.

The existing Metadusk-owned staging mode remains separate: `IDENTITY_DATABASE_OWNER=metadusk` (the default), explicit `IDENTITY_AUTO_MIGRATE=true`, and the configured staging database URL. No staging database was changed by this implementation.

This establishes the database ownership and migration boundary, not a complete customer deployment qualification. Before customer production use, qualify the supported PostgreSQL versions, customer role grants/least privilege, TLS CA/hostname verification, backup/restore, upgrade/rollback procedures, and cross-instance account-security conformance against a disposable customer-owned test database. The first-party runtime still requires PostgreSQL; database-free first-party durable account security is not claimed.



## 11. Post-launch customer onboarding and production validation

TradeMate is deferred as a DII customer integration until after the DII launch. This is a sequencing decision only; it does not change DII architecture or remove reusable provider capabilities.

After launch:

1. Onboard TradeMate through the same published provider contracts, customer-owned infrastructure boundary, tenant provisioning, documentation and conformance process available to every DII customer.
2. Do not add a TradeMate-only runtime branch, privileged bypass, hidden configuration, special database ownership assumption or launch-time dependency.
3. Qualify its integration in isolated staging first, including identity-provider conformance, metadata/OAuth state durability, distributed rate limiting, signing, tenant isolation, security controls, recovery and operational readiness.
4. After explicit production authorization and customer approval, use TradeMate as a real customer integration to exercise DII production functionality through controlled canaries and end-to-end validation. Scope, monitoring, rollback, test accounts/data and success criteria must be approved before each production test.
5. Treat findings as general DII product improvements. Fix the shared capability or provider contract rather than introducing customer-specific product behavior.

TradeMate's future production validation is not permission to deploy, connect customer systems, run writes, or conduct production tests before launch approval. MIS remains optional and is not a DII launch dependency; any later MIS-backed mode requires its own qualification and change approval.


## 12. Owner-confirmed DII deployment choices — 2026-12-13

DII must be delivered as one product with three selectable deployment/integration modes. These are customer choices, not three separate products:

1. **DII standalone (database-free):** install and operate DII without a customer database or MIS. The installation package supplies the supported runtime components and defaults. Capabilities that require durable shared state must use an explicitly supported authority or be reported as unavailable; DII must not claim process memory is durable.
2. **DII with a customer-owned database:** the customer may connect an existing supported database. The DII installation package must include the database drivers, provider adapters, configuration/installation tooling, versioned schema/migration bundle, validation and conformance tooling. The customer remains the database owner and controls credentials, schema application, backups, retention, access policy and availability. Database configuration is optional; its absence must not block standalone mode.
3. **DII with Metadusk MIS:** once MIS is developed, released and independently qualified for the required DII persistence contracts, customers may select MIS as the data-management/persistence layer. MIS is currently under development and is not an available production dependency or DII launch blocker.

The customer-facing installation flow must present these choices explicitly. Do not require customers to build or separately operate metadata APIs, distributed rate-limiter services or other DII support services merely to install DII. Where a capability requires shared/durable state, provide a DII-bundled supported implementation/adapter or a clearly documented optional integration. Any external provider must be an explicit opt-in, not a hidden prerequisite.

The implementation and release documentation must not describe the delegated HTTP metadata API and HTTP distributed rate limiter as universal mandatory customer dependencies. Reconcile the current delegated-production template, installer allowlist, preflight, production qualification, tests and deployment guide with these three modes. Preserve secure fail-closed behavior for stateful capabilities; do not replace durable guarantees with unsafe in-memory fallbacks.

MIS integration is a future selectable mode. Do not add MIS dependencies to DII runtime, CI, deployment, AWS/Cloudflare infrastructure or launch gates while MIS is under development. Qualify the versioned DII-to-MIS contract and operational boundary before enabling it.

## 13. Owner-directed standalone first-party state-authority amendment — 2026-12-17

The owner has approved in principle a **separately operated Metadusk durable identity-state service** for the standalone + first-party identity profile. This is an explicit, narrowly scoped amendment to the former no-fourth-mandatory-authority rule (including the restriction recorded by merged DII PR #272).

This amendment preserves the distinction between the DII application and its selected state authority:

- DII Identity Core remains database-free. It does not embed, provision, own or directly connect to a database.
- The separate Metadusk service is the durable transactional state authority for standalone first-party identity records, registration idempotency, lifecycle/status/revocation, recovery state and privacy-minimised identity audit history.
- DII remains the logical identity authority and policy/API owner. The state service is not a second customer-facing identity provider and must not independently make identity-policy decisions.
- The customer connects no database and does not provision or operate this service. It is an explicit Metadusk-operated dependency for this one profile, not a fourth customer storage choice.
- Delegated identity continues to use the customer's identity/provider authority. Customer-owned database mode remains customer-controlled. MIS remains storage/metadata only and is not an identity or credential authority.
- MAS remains the authority for password verifiers, passkeys, MFA factors, authentication challenges, sessions, refresh tokens, token issuance/signing/validation/revocation and JWKS.
- The state service must not store MAS credentials, MFA secrets, authentication sessions, refresh tokens, signing private keys, raw proofing evidence or MTS provider payloads.
- The selected authority must be explicitly configured and health-checked. If unavailable, affected first-party stateful operations fail closed. No process-memory, MIS, customer database or alternate-provider fallback is permitted.

**Approval boundary:** this records architecture direction only. No AWS product, database engine, region, account, topology, API path, schema, IAM, secret, key, infrastructure, runtime implementation or production deployment has been approved. The architecture ADR must be finalized and independently reviewed before implementation. Provisioning and implementation require separate explicit approval.

This section also supersedes the section 12 default that external providers are always opt-in for standalone + first-party only: the separately operated Metadusk state service is an explicit owner-approved required dependency for that profile. It does not require the customer to provision or operate it. All other external-provider integrations remain explicitly selected/opt-in as their contracts specify.

The existing first-party PostgreSQL staging profile documented in the Identity Core README remains a customer-owned staging integration and legacy implementation asset; it is not the new standalone Metadusk state service and does not override MAS ownership of credentials, MFA or sessions. A migration from legacy DII account-security/session storage to MAS requires its own versioned contract, data-flow and recovery plan.

This approval does not automatically extend the new state service to MIS + first-party. MIS remains metadata/protocol storage only and cannot become identity authority; the MIS + first-party state authority remains a separate unresolved architecture decision and qualification blocker.

This amendment does not weaken MTS's zero-database/transient boundary and does not authorize any MTS persistence.

