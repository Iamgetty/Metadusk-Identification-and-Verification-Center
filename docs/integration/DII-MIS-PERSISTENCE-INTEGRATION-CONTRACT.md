# DII ↔ Metadusk MIS persistence integration contract

**Status:** target contract for future implementation. MIS is under development. This document does not enable MIS in DII, create an MIS runtime dependency, or authorize a production connection.

## 1. Integration boundary

DII must integrate with MIS through a versioned provider adapter. DII must not query MIS's internal database directly, depend on MIS table names, or require MIS to expose a DII-specific database schema.

The adapter belongs inside the DII installation package and translates DII's existing provider contracts into MIS operations. MIS remains the persistence/data-management authority for the selected deployment. The DII HTTP/API contract remains unchanged.

MIS mode is selected explicitly as `IDENTITY_PERSISTENCE_PROVIDER=metadusk-mis` only after the MIS service and adapter have passed the qualification gates in this document. Until then, this setting is unsupported and must fail startup; DII must not silently fall back to process memory or a customer database.

## 2. DII provider contracts to implement

The adapter must first implement the existing metadata contracts without weakening them:

| Contract | Current DII version | Required behavior |
|---|---:|---|
| Customer metadata store | `1.1.0` | Applications, organisations, service identities and federation registries |
| OAuth/OIDC state store | `1.2.0` | Consent, pending requests, authorization codes, issued-token records and revocation |
| Customer identity provider | `2.0.0` (if MIS owns customer accounts) | Authenticate, verify/revoke sessions, retrieve identity and update profile |
| Account-security rate limiter | Function contract used by DII runtime | Atomic per-subject and per-IP windows; fail closed on unavailable authority |

The current metadata method groups are defined by `apps/identity-core/src/customer-metadata-store.mjs`. The adapter must satisfy `validateCustomerMetadataStore()` and the existing metadata/OIDC conformance suites. Optional methods already used by DII (including authorization-code challenges, refresh-token rotation and OIDC login/session snapshots) must be implemented before the corresponding feature is advertised as supported.

The customer identity provider is a separate authority boundary. MIS must not become the identity authority merely because it stores metadata. If MIS will store account credentials or sessions, it must separately implement the versioned customer identity provider contract and its account-security, MFA, WebAuthn and deletion capabilities. If an external OIDC provider remains the identity authority, MIS stores only the DII metadata and protocol state assigned to it.

Signing keys, email delivery and edge/network protections remain separate provider boundaries. MIS must not receive signing private keys or become a secret transport for unrelated provider credentials.

## 3. Required semantics

MIS operations must provide the following semantics, not merely CRUD endpoints:

- **Tenant isolation:** every operation carries a verified tenant context; no caller-controlled tenant override. Cross-tenant reads and writes fail closed.
- **Atomic single-use:** authorization-code redemption, pending-request consumption, refresh-token rotation and one-time challenge consumption are atomic under concurrency. A successful credential/code must not be redeemable twice.
- **Revocation correctness:** token/session revocation is visible to every DII instance within the documented consistency bound. No process-local cache may override a confirmed revocation.
- **Expiry:** TTL and expiry are enforced by MIS on read and write; cleanup jobs are supplementary, not the security boundary.
- **Uniqueness:** client IDs, active federation audiences, tenant-scoped identity keys and other contract uniqueness constraints are enforced transactionally.
- **Concurrency:** concurrent create/rotate/revoke operations have deterministic outcomes and do not resurrect revoked state.
- **Idempotency:** retryable write operations define idempotency keys or equivalent deduplication semantics. A network timeout must not cause duplicate identities, grants or token families.
- **Failure behavior:** unavailable, timed-out, malformed or stale MIS responses fail closed for authentication, authorization, revocation and one-time operations. DII never falls back to memory or another provider.
- **Data minimization:** MIS stores only fields required by the relevant contract. Passwords, access tokens, refresh tokens, client secrets and OIDC tokens must be hashed or encrypted according to the DII/MIS data classification; never log raw credentials.
- **Deletion and retention:** tenant deletion, identity deletion, retention expiry, legal hold and backup expiry must have explicit lifecycle semantics and auditable completion.
- **Auditability:** privileged data changes, schema changes, access-policy changes and tenant lifecycle operations are attributable and tamper-evident.

## 4. Transport and service security

The adapter-to-MIS transport must use authenticated service-to-service communication with TLS certificate verification. Prefer workload identity or short-lived scoped credentials over static long-lived bearer tokens. The adapter must bind the authenticated workload to an explicit DII service identity and tenant authorization policy.

The MIS API must enforce request size limits, strict schemas, bounded pagination, timeouts, concurrency limits and rate controls. DII must not pass arbitrary SQL, table names, query fragments or unrestricted filter expressions.

Credentials are injected from the deployment secret manager at runtime. No MIS secret belongs in Git, image layers, logs, CI output or customer-facing DII configuration exports.

## 5. Versioning and compatibility

- Publish a versioned MIS API and DII adapter contract independently.
- Pin the adapter to a supported MIS API compatibility range; reject unsupported versions at startup.
- Additive optional fields may be introduced compatibly. Breaking changes require a new major contract version and an explicit migration plan.
- MIS schema migrations are owned and executed by MIS. DII must not run MIS migrations.
- Adapter upgrades must support rolling compatibility across the documented overlap window.
- No runtime auto-fallback is permitted during an upgrade or outage.

## 6. Required qualification suite

MIS mode cannot be enabled until all of the following pass against a production-equivalent MIS environment:

1. Existing DII metadata and OAuth/OIDC provider conformance suites.
2. Tenant-isolation tests across every registry and operation.
3. Parallel authorization-code redemption and refresh-token rotation race tests.
4. Revocation visibility tests across multiple DII instances.
5. Expiry tests with clock skew and delayed cleanup.
6. Idempotent retry tests after connection reset and ambiguous timeout.
7. MIS outage, partial outage, malformed response and latency tests proving fail-closed behavior.
8. Backup/restore and point-in-time recovery tests, including post-restore revocation correctness.
9. Tenant deletion, retention, export and audit evidence tests.
10. Load, connection-pool, back-pressure and bounded-resource tests.
11. Security review of workload identity, authorization, TLS, secret handling and audit integrity.
12. A migration/cutover rehearsal from customer-owned PostgreSQL and a rollback rehearsal that does not silently split writes.

Qualification results must record the exact MIS API version, DII adapter commit, schema version, test evidence, known limitations and approving owners.

## 7. DII installation behavior

When MIS mode is eventually released, the installer will show three customer choices:

1. Standalone DII — no DII-owned database; full identification capability parity is required. The current memory-backed preview is not production-qualified.
2. DII + customer-owned database — DII-bundled drivers/adapters and schema/conformance tooling; customer owns the database and migrations.
3. DII + Metadusk MIS — managed persistence through the qualified DII-to-MIS adapter.

Until qualification is complete, option 3 must be marked unavailable/in development, not selectable for production. DII's current CI, image, staging and production deployment must not require MIS. A customer that does not select MIS must not be forced to create an MIS account, secret or endpoint.



## 8.1 Current runtime guard and standalone parity correction

The owner-approved [storage-mode parity and state contract](../architecture/DII-STORAGE-MODE-PARITY-AND-STATE-CONTRACT.md) supersedes the older non-durable/single-instance description above. Standalone must deliver the same identification capability and assurance quality as customer-owned and MIS modes; process-local memory is a preview only. See the portable credential and state-authority architecture for the no-DII-database implementation.

The runtime now explicitly rejects `IDENTITY_PERSISTENCE_PROVIDER=metadusk-mis` until a versioned MIS adapter and production-equivalent qualification exist. It must not silently start with memory or customer PostgreSQL when MIS is selected.
