# DII identity-registration authority and MAS idempotency audit

**Audit date:** 2026-12-17  
**Audited base:** `main` at `650fa670f26e2f065ceb63c6236a8bba7fd32e13`  
**Scope:** read-only source audit of the six storage/identity-authority profiles and the DII–MAS v0.1 identity-registration contract.  
**Disposition:** no profile is currently proven to implement the MAS `registrationRequestRef` operation with durable, atomic retry/recovery semantics. This is not a production qualification.

## 1. Keep two separate requirements distinct

The shared storage-mode matrix has an `identity.registration` capability check. Separately, the DII–MAS v0.1 protocol defines a MAS-to-DII registration request containing `tenantId`, `clientId`, `principalType`, `registrationRequestRef` and identity attributes (`email`, `displayName`). The response distinguishes `created`, `already_processed`, `conflict` and `rejected`; successful/replayed outcomes return the same principal and subject references, while conflict/rejected outcomes disclose neither reference.

Passing a generic registration capability test would not, by itself, prove the DII–MAS protocol's atomic idempotency requirement. The request reference must be reserved and committed by the selected identity authority, with exact-content retry recovery and changed-content conflict handling. That guarantee must survive concurrent requests, process restart and multiple DII instances.

## 2. Current source findings

### Delegated customer identity provider

- `customer-identity-provider.mjs` contract v2.0.0 requires `authenticate`, `verifySession`, `revokeSession`, `getIdentity` and `updateProfile`. It does not expose a registration/create operation.
- Its DII adapter deliberately rejects `identityService.register()` with `IDENTITY_REGISTRATION_DELEGATED` / HTTP 409 and rejects DII lifecycle mutation. The customer application remains the account-registration and lifecycle authority.
- The current conformance runner's `identity-registration-delegation` check proves only that DII refuses to create a shadow account. It does not create a synthetic customer identity through the customer's own registration interface and read it back.
- The evidence normalizer currently maps that negative boundary check to shared `identity.registration` for delegated authority. This is insufficient evidence for the full registration capability and must not be described as a successful end-to-end registration test.

### First-party standalone / no connected database

- The portable first-party authority contract is v1.2.0 and exposes `registerCredential` with an `idempotencyKey`, plus durable-state, cross-instance and idempotent-retry guarantees that the provider must declare and prove.
- `portable-identity-credential-service.mjs` issues proofed holder-bound credentials through that external authority. This is not the DII–MAS v0.1 person-identity registration message: it accepts proofing and holder-key material, not the MAS request's email/display-name registration attributes and `registrationRequestRef`.
- `run-portable-identity-authority-conformance.mjs` is present and exercises portable credential issuance, proofing, holder presentation, revocation, recovery/key rotation, export/deletion, OIDC expiry and audit receipts. Its current script does not test a same-key exact retry, changed-content conflict, concurrent duplicate request, or a MAS `registrationRequestRef` reservation/commit.
- The portable runner is not wired into the current shared matrix process runner: `storage-mode-process-runners.mjs` lists seven runners and omits `portable-identity`; `storage-mode-cell-runner.mjs` accepts only those seven IDs; `storage-mode-runner-evidence.mjs` has no portable runner check allow-list or mapping; and `run-storage-mode-conformance-matrix.mjs` constructs that process-backed registry. The runner inventory's earlier statement that portable evidence is mapped into standalone/first-party shared checks is therefore ahead of the executable wiring on this audited main revision.
- Result: standalone/first-party remains unqualified for the shared registration check and does not establish MAS request-reference idempotency.

### Customer-owned database

- In delegated mode, the customer identity-provider contract still delegates account creation to the customer application; the DII provider interface has no registration operation. The separate customer-database authentication provider contract is focused on credential lookup/authentication, session/MFA operations and identity lookup; it does not define the MAS request-reference registrar operation.
- In first-party mode, the native DII registration path remains password-bearing. The HTTP route forwards the registration body to its injected identity service; the built-in `IdentityService.register` validates and hashes a password before calling its repository. That is not the credential-free MAS v0.1 request, and the audited route does not invoke a MAS registration adapter.
- The PostgreSQL first-party adapter and account-security integration tests establish other durable/concurrency behaviours, but the inspected registration interface and route do not accept or atomically persist `registrationRequestRef` with request-content binding and retry-result recovery.
- Result: neither delegated nor first-party customer-owned DB mode is proven for the MAS registrar contract.

### Metadusk MIS

- The MIS DII adapter is a metadata-store adapter. It recursively rejects credential/verifier/secret fields and explicitly fails closed for application/service-identity credential authentication and rotation.
- It does not implement the DII–MAS identity registrar or identity registration idempotency operation. The shared runner inventory also records no complete MIS identity conformance runner.
- Result: neither delegated nor first-party MIS cell is qualified for registration; MIS metadata persistence must not be treated as an identity-registration or credential authority.

## 3. Six-profile disposition

| Storage mode | Delegated authority | First-party authority |
|---|---|---|
| Standalone / no connected DB | Customer owns registration; DII negative-boundary test is not end-to-end customer registration evidence. | Portable credential runner exists but is not wired into the shared matrix and does not test MAS `registrationRequestRef` semantics. |
| Customer-owned DB | Customer owns registration; current DII provider contract has no registration method or MAS registrar operation. | Native password-bearing registration exists, but no credential-free MAS registrar or request-reference idempotency evidence. |
| Metadusk MIS | MIS stores approved metadata only; no registrar or complete cell runner. | MIS does not own identity/credential authority; no registrar or complete cell runner. |

**Current conclusion:** 0/6 profiles have source-backed evidence for the MAS v0.1 atomic `registrationRequestRef` contract. This is a source-audit conclusion, not a claim that no customer system could implement registration; it means the current DII integration contracts, runners and route wiring do not prove it.

## 4. MAS-side dependency

The MAS registration orchestration remains an injected DII registrar port. MAS's credential repository is an interface, not an approved durable production adapter. No MAS production registration endpoint, concrete DII adapter, or selected persistence authority is established by the HTTP-signature prototypes. A transport-neutral signed request/response prototype does not supply registration persistence or idempotency.

## 5. Required closure sequence

1. Define the exact identity-registration authority for each of the six profiles without changing the three storage choices or the two authority models.
2. For delegated profiles, qualify the customer's actual registration API/adapter and readback; keep DII from creating shadow identities. Define how MAS is permitted to invoke that customer-owned registration authority, if the DII–MAS protocol applies to that profile.
3. For first-party profiles, define one credential-free DII registrar port matching the pinned v0.1 schema. Do not route MAS requests into the existing password-bearing registration route.
4. Implement `registrationRequestRef` reserve/commit/recovery inside the same selected identity authority that owns the identity record. Require tenant + client + request-reference uniqueness, canonical request-content binding, same-content replay recovery, changed-content conflict, concurrent single-winner behaviour, restart recovery and cross-instance consistency.
5. Build real profile-specific synthetic runners. Do not wire the portable runner into standalone/first-party until the owner explicitly approves its external authority topology and state ownership; add dedicated MAS registrar tests for exact retry, changed-content conflict and concurrent duplicate requests. Do not map a negative DII-delegation check as a complete registration pass.
6. Add customer-owned first-party and MIS-backed first-party/delegated registrar coverage only after their real adapters and ownership semantics exist. Do not use MIS metadata as a substitute for identity authority.
7. Add a MAS durable credential adapter with atomic tenant/enrollment-reference uniqueness and test its recovery ordering against the DII registrar. No persistence authority is selected by this audit.
8. Re-run the full six-cell matrix using actual protected synthetic environments and exact runner outputs. The evaluator must continue to report `productionQualified: false`; independent security review and operational qualification remain separate gates.

## 6. Explicit non-actions

This audit does not add an endpoint, route, transport, persistence adapter, replay store, database, cache, KV/Durable Object/R2 state, or new state authority. It does not alter DII/MAS runtime ownership, MIS, MTS, TradeMate, AWS, Cloudflare, IAM, secrets, or deployments. No PR is merged. The HTTP-signature prototype PRs remain separate and require independent review.

## 7. Portable standalone authority topology — additional ownership gate

The portable first-party runtime is not merely a test fixture or a stateless proof verifier:

- `createPortableIdentityRuntime()` connects to an external durable portable-identity authority. Its contract assigns that authority durable credential status, atomic challenge consumption, recovery, revocation, audit receipts, privacy operations and OAuth/OIDC state.
- The same runtime separately connects to an external audit-checkpoint witness and requires its readiness before starting. The witness participates in checkpoint consistency and rollback-resistant audit progression.
- DII retains signing and verification responsibilities, but standalone first-party runtime therefore depends on two external stateful services in addition to DII's own signing/proofing/holder-verification dependencies.
- The portable authority's declared guarantees are not proof of those guarantees; the existing conformance runner is intended to exercise live external endpoints. Its environment requires protected authority and witness configuration.

This topology may be a viable design candidate, but the current owner-approved records do not explicitly select these external services as the standalone first-party state authorities or resolve their relationship to the no-fourth-authority constraint. Treating them as already approved and wiring their runner into the six-profile launch gate would silently make an architecture decision. Therefore the runner remains unregistered pending an explicit architecture decision that names the authority owners, state scope, failure/recovery semantics, privacy/retention controls, trust roots and operational responsibilities. No new service or state authority is approved by this audit.

This is separate from the MAS registration gap: even if the portable authority topology is approved, its `registerCredential` operation and `idempotencyKey` do not implement the MAS v0.1 person-registration message or `registrationRequestRef` semantics.

## 8. Reconciliation with the superseded DII-operated state-authority ADR

A repository-history check found an older architecture record that conflicts with the later no-fourth-authority decision:

- `docs/architecture/ADR-DII-METADUSK-OPERATED-STATE-AUTHORITY.md` was added by commit `7412fd3b6b4d02b5419f1fd3bf9d1b641977f82d` on 2026-12-16. Its text says “Approved for implementation” and proposes a DII-operated Cloudflare Durable Object/SQLite primary state plane plus an AWS DynamoDB/S3 audit witness.
- DII PR #272 was subsequently merged to `main` as `8d884c74bbcbbaf47e313f6b7d72bade30a59d2a`. Its title is “align six-cell launch gate with no-fourth-authority decision”; its standalone architecture replacement explicitly says there is no fourth mandatory external state authority and prohibits DII-managed Durable Object/SQLite, KV, R2, hidden persistence and another mandatory state-authority service.
- The PR #272 replacement specifically identifies the `metadusk-dii-state-authority` Worker and Durable Object SQLite namespace as superseded historical artifacts that must remain disconnected from standalone identity runtime. It also states that the portable external-authority proposal is not approved for standalone implementation.

**Precedence:** the later merged PR #272 decision controls. The older ADR's “approved for implementation” status is stale and must not be treated as current authorization. The ADR should be marked superseded in a follow-up documentation correction; this audit does not rewrite it or make an architecture change.

The repository still contains `apps/identity-core/cloudflare/dii-state-authority-worker.mjs` (main blob `d58bc57f4013fceaf3468cb33dad848514246090`) and `apps/identity-core/wrangler.dii-state-authority.toml` (main blob `c8bcd81cfe210fd8232ee02e78490582854ee4d2`). Their presence is source history, not permission to connect, deploy, reactivate or use them as standalone conformance evidence. Do not wire the portable runner or this Worker into the six-profile matrix. Do not create a replacement fourth authority.

This reconciliation does not change the six-profile product requirement. It confirms that `standalone:first-party` remains blocked until a design satisfies the full identity capability contract without violating the later no-fourth-authority boundary. If those constraints cannot be reconciled, the conflict must return to the owner for an explicit decision; implementation must not choose a side silently.

## 9. Source-level qualification of the no-database first-party portable runtime

A follow-up source audit of `main` confirms that the existing portable implementation is not a self-contained, stateless first-party identity authority:

- `apps/identity-core/adapters/portable-identity-runtime.mjs` composes `createHttpPortableIdentityCredentialAuthority()` and `createHttpPortableAuditCheckpointWitness()` as two separately configured HTTPS services. Startup requires both health checks to pass; the credential authority and audit witness have distinct endpoint/token configuration, and the runtime health check continues to require both.
- `apps/identity-core/src/portable-identity-credential-authority-contract.mjs` defines 30 required operations and production guarantees including durable state, atomic credential lifecycle, immediate revocation, cross-instance consistency, holder recovery, audit receipts/history, privacy export/deletion and atomic OAuth single-use. This is a stateful identity authority, not merely a proof verifier.
- `apps/identity-core/src/portable-audit-checkpoint-witness.mjs` requires an independently durable witness with `read()` and `advance()` and verifies rollback-resistant monotonic checkpoints through atomic compare-and-set. `apps/identity-core/adapters/http-portable-audit-checkpoint-witness.mjs` implements that as a separate remote service with its own HTTPS endpoint and secret.
- `apps/identity-core/src/portable-identity-credential-service.mjs` also requires a managed signing-key store, an approved external proofing verifier and a WebAuthn/passkey holder-proof verifier. Those are additional service/security dependencies; do not conflate them with the two durable state authorities or imply they have been selected or production-qualified.
- `apps/identity-core/test/portable-identity-runtime.test.mjs` proves composition and fail-closed readiness against synthetic HTTP fixtures. It does not prove a real provider's durability, isolation, atomicity, operational independence or production security.

**Qualification result:** the portable runtime is an implementation prototype for a first-party no-connected-database design, but its required two durable remote state authorities have not been reconciled with the controlling no-fourth-mandatory-authority decision in merged PR #272. The source code and synthetic tests cannot override that architecture decision. The runtime must remain disconnected and must not be counted as standalone first-party conformance evidence.

**Next decision boundary:** before any wiring, an explicit architecture reconciliation must identify whether the identity authority and independently operated audit witness are permitted under the no-fourth-authority rule, whether their independence is a security invariant that cannot be collapsed, who owns each service and its data, and how the design meets the full parity contract. If the approved constraints cannot accommodate both state authorities, return the conflict for owner decision; do not merge them into one service, weaken rollback protection, replace either with process memory, or create a hidden persistence layer as an implementation shortcut.

This source audit changes no runtime behavior and does not select a provider, signing-key product, endpoint, region, key custody model or production topology.

## 10. DII–MAS registration authority applicability is not yet explicit

A cross-repository contract review exposes an additional integration boundary that must be settled before implementing the registrar:

- The pinned DII–MAS v0.1 `IdentityRegistrationRequest` requires `principalType: "person"` and contains tenant/client context, `registrationRequestRef`, email and display name. It has no field identifying the selected DII identity-authority model or an explicitly delegated customer registrar.
- MAS `IdentityRegistrationService.register()` creates a password verifier and persists it in the MAS credential repository after the injected DII registrar returns a successful immutable subject reference. It therefore assumes MAS is the password-credential authority for the enrolled principal.
- DII's customer identity-provider contract v2.0.0 requires authentication/session/identity lookup/profile update but has no create-registration method. `createCustomerIdentityServices().identityService.register()` explicitly rejects registration with `IDENTITY_REGISTRATION_DELEGATED` / HTTP 409; its contract comment assigns password verification, account records and session persistence to the customer integrator.
- DII's native `IdentityService.register()` instead accepts a password and hashes it locally before repository creation. The current `/v1/identities` route forwards the request body to its injected identity service and does not invoke the DII–MAS v0.1 validator, MAS adapter or HTTP-signature prototype.

These source contracts do not currently define how MAS can enroll a password while the delegated customer remains the authority for password verification and account/session lifecycle. Calling the existing MAS registrar for delegated identities would risk creating a second credential authority; adding a `register` method to the customer provider without a versioned contract and authority/consent semantics would also be an unreviewed API change.

**Required resolution before implementation:** explicitly state whether DII–MAS v0.1 identity registration is first-party-authority-only. That is the least ambiguous interpretation of the current MAS password-verifier sequence and delegated-provider ownership contract, but it is not yet written as a binding cross-repository decision. Until approved, do not invoke MAS registration for delegated principals. If delegated registration must be brokered through MAS, define a separate versioned contract in which the customer registrar remains authoritative and MAS does not store or verify a duplicate customer password; specify authentication, idempotency, conflict and recovery semantics for that authority.

This is a contract-applicability finding, not a selected implementation. It does not change provider contract v2.0.0, DII–MAS schema v0.1, MAS code, routes or credential ownership.

## 11. First-party standalone registration authority — owner direction approved in principle

The owner has approved the architectural direction to authorize a Metadusk-operated durable identity authority for the standalone first-party profile, subject to a new architecture ADR, service/provider evaluation and independent security review. This direction resolves the earlier choice between preserving the no-fourth-authority rule and authorizing durable first-party state.

This approval explicitly reopens and amends the no-fourth-mandatory-authority decision recorded in merged PR #272 **for the standalone first-party profile only**. It does not revive the superseded Cloudflare Durable Object/SQLite + AWS DynamoDB/S3 witness proposal. The historical Worker, Wrangler configuration and portable authority prototype remain disconnected and unapproved.

### Why the durable authority is necessary

The owner-approved storage parity contract requires standalone first-party DII to provide registration, lifecycle, status/revocation, recovery, session/protocol state and privacy-minimised audit/history at the same externally observable capability level as customer-database and delegated-provider modes. DII–MAS v0.1 registration additionally requires:

1. Tenant-scoped unique `registrationRequestRef` reservation.
2. Atomic create-or-read under concurrent requests and across process restarts/instances.
3. Exact retry returns the same canonical `principalRef` and `subjectRef`.
4. Changed normalized content under the same reference returns `conflict` without disclosing existing subject references.
5. Duplicate identity detection under a different request reference without account enumeration.
6. Durable lifecycle, recovery, revocation and deletion state.

A stateless signer/verifier and portable holder credentials cannot alone provide these global consistency, atomicity and durable lifecycle guarantees. The authority must therefore be explicit, durable, independently operated and qualified.

### What the owner has and has not approved

**Approved in principle**
- A Metadusk-operated durable identity authority may be introduced for standalone first-party DII.
- DII remains the identity authority; MAS remains the authentication/credential authority.
- Customer-owned database mode and delegated customer-authority mode remain supported and optional.
- MIS remains storage-only and is not promoted to identity or authentication authority.
- A new ADR and evidence-based provider/topology assessment must precede implementation.

**Not approved or selected**
- No AWS service or database engine (including RDS/Aurora PostgreSQL, DynamoDB or another option) is selected.
- No Cloudflare Durable Object, SQLite, KV, R2, S3 witness or multi-authority topology is authorized.
- No region, account, network topology, tenant partitioning, encryption/key custody, backup/restore, retention, deletion, RPO/RTO, availability target, cost envelope or operational owner is selected.
- No schema, endpoint, runtime adapter, migration, secret, IAM policy, infrastructure or production deployment is authorized.
- This owner direction is not an independent security review and does not qualify production.

### Required architecture work before implementation

Create a new ADR and compare candidate designs against:
- Atomic tenant-scoped registration reservation and idempotency, duplicate detection and cross-instance consistency.
- Transaction boundaries for identity record + registration request + audit event, including crash recovery and outbox/event delivery where required.
- Identity lifecycle, immediate revocation semantics, recovery, privacy export/deletion and tamper-evident audit requirements.
- Tenant isolation, least privilege, encryption at rest/in transit, key custody/rotation and separation of duties.
- Backup/restore, disaster recovery, regional resilience, RPO/RTO and tested operational runbooks.
- Data residency, retention/deletion obligations, observability without sensitive payload leakage and incident response.
- Availability, scaling, latency, cost and operational burden at realistic early-stage and global scale.
- Clear service ownership: DII owns identity state; MAS owns authentication credentials/sessions/tokens; MIS stores only explicitly approved metadata/protocol state.
- Failure-mode behavior and conformance tests for all six storage-mode/identity-authority profiles.

The design should prefer one clearly designated durable identity authority with transactional guarantees over an unnecessarily split set of independent state authorities. Audit integrity and signing-key custody must be evaluated as explicit security controls; do not assume that they require a second database/witness until the threat model demonstrates it.

### Current execution gate

The standalone first-party runner remains unmapped and unqualified until the ADR selects an architecture and a real implementation proves atomicity, durability and recovery. The six-profile gate remains closed. Do not wire the MAS registrar or DII endpoint yet. Do not reuse the superseded DO/AWS topology, add hidden persistence, or silently fall back to MIS/customer DB.

## 12. Approved state-authority direction and unresolved cross-service registration — 2026-12-17

The owner approved in principle a separately operated Metadusk durable identity-state service for standalone + first-party DII. This is a scoped amendment to the former no-fourth-authority rule. DII Identity Core remains database-free and calls the service through a narrow authenticated API; the customer connects no database and does not operate the service. DII remains the logical identity authority and policy owner. The service is the durable transaction/state authority, not a separate customer-facing IdP.

The current preferred database candidate for detailed qualification is Aurora PostgreSQL, with RDS for PostgreSQL as the relational alternative. Aurora DSQL is not the leading candidate because its current documented feature surface lacks PostgreSQL RLS, while DII's existing tenant-isolation patterns use RLS. DynamoDB remains a challenger only if a deliberate data-model redesign and equivalent tenant-isolation proof justify it. No database product, account, region, topology, API path, schema, IAM, secret, infrastructure or deployment is selected or authorized. See the new ADR at ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md.

### Cross-service MAS recovery remains a separate blocker

The new DII state authority cannot make DII identity registration and MAS credential persistence one atomic database transaction. MAS still has no approved durable production credential adapter. A crash after DII creates the identity but before MAS commits the credential must be recoverable without duplicate identities or credentials.

Before wiring the registrar, the DII–MAS protocol must specify a durable MAS enrollment intent, stable request reference and canonical request digest; DII exact-retry recovery; atomic MAS credential commit; crash/retry behaviour at every boundary; and when authentication becomes available. The current v0.1 result statuses do not yet specify a cross-service pending/activation transition. Do not invent a new endpoint or status in implementation. Resolve this through a versioned protocol decision with MAS ownership and independent review.

The legacy password-bearing DII registration route remains out of scope for MAS. Delegated customer registration remains customer-authoritative and must not create DII shadow accounts. MIS remains metadata/protocol storage only. The owner approval is limited to standalone + first-party; MIS + first-party still has no selected identity-state authority and remains unqualified. No registration endpoint, persistence adapter, route, or runner was implemented by this audit.

### Qualification status

- Standalone + first-party remains unqualified until the separate state service exists and its real transactional semantics pass conformance.
- MAS remains unqualified for durable registration until its credential repository and recovery sequence are implemented and tested.
- All six storage/authority profiles remain unqualified; CI success is not production qualification.
- Independent security review is mandatory before implementation acceptance and production use.

## 13. Legacy first-party PostgreSQL schema boundary — 2026-12-17

A direct read of the current Identity Core migration set confirms that the first-party PostgreSQL schema is not a ready-made schema for the new standalone authority:

- Migration 0001 defines a global identities table with no tenant_id, globally unique email_normalized, and password_hash in the identity row.
- The same migration stores identity sessions, applications, organizations, OAuth authorization codes/consents, signing-key references and identity audit events in the same database schema.
- Migration 0008 adds password-reset/email-verification tokens, MFA credentials/enrollments, recovery-code hashes and MFA login challenges.
- Migration 0003 makes identity audit events append-only, but the inspected core migration set does not establish tenant RLS for these first-party identity tables.
- The optional customer metadata schema separately demonstrates tenant-scoped RLS patterns; that is not evidence that the legacy first-party identity schema is tenant-isolated.

Therefore the new Metadusk state service requires a new tenant-aware schema and migration lineage. Do not copy the legacy first-party schema unchanged. The new service must not store password verifiers, passkeys, MFA factors/secrets, authentication sessions, refresh tokens, token-signing private keys or raw proofing evidence. A separately reviewed migration/data-flow plan is required to move the legacy DII account-security/session responsibilities to MAS; no migration or data movement is authorized by this audit.



## 14. Reconciliation with the later owner-approved state-authority direction and registration applicability — 2026-12-17

This addendum is later than sections 8–9 and controls where they conflict.

### State-authority decision precedence

Sections 8–9 accurately recorded the earlier audit's reading of merged PR #272, which prohibited a fourth mandatory state authority. The owner subsequently approved in principle a separately operated Metadusk durable identity-state service for **standalone + first-party only**, recorded in `ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md` on this branch.

That later scoped decision supersedes the earlier no-fourth-authority constraint only for standalone + first-party. Therefore the statements in sections 8–9 that no external state authority is approved for standalone + first-party are historical and no longer current. The following remain controlling:

- DII Identity Core remains database-free and calls the separately operated service through a narrow authenticated API.
- The state service is a durable transactional state authority, not a second customer-facing IdP; DII retains identity policy and lifecycle authority.
- No database product, account, region, topology, endpoint, schema, IAM, secret, infrastructure or deployment has been selected or authorized.
- The historical Cloudflare Durable Object/SQLite plus AWS DynamoDB/S3 witness proposal remains superseded and disconnected.
- The approval does not extend to MIS + first-party. That profile remains unresolved and unqualified.
- Customer-owned DB and delegated-provider modes retain their separate ownership. MIS remains storage-only. MTS remains transient and zero-database.

### DII–MAS registration applicability

The new companion document `DII-MAS-REGISTRATION-APPLICABILITY-AND-V0.2-DESIGN.md` records the six-profile applicability analysis and the proposed recovery questions. The v0.1 MAS-to-DII person-registration request is not a universal registrar for every storage/authority profile.

In particular, delegated customer identity remains customer-authoritative for registration, password verification, account lifecycle and sessions. MAS must not create a competing password authority or a DII shadow identity. Applying MAS's current password-enrollment orchestration to delegated identities requires a separate explicit, versioned customer-authorized contract; no such contract is established here.

For customer-owned DB + first-party, the optional customer-controlled identity adapter would need a credential-free DII registrar with the v0.1 atomic request-reference semantics. The inspected legacy password-bearing route is not that registrar. For MIS + first-party, the state authority remains unresolved; MIS cannot substitute for it.

### MAS orchestration gap clarified

The current MAS `IdentityRegistrationService` calls DII before it looks up or creates the MAS credential record. The inspected code does not first persist a durable enrollment intent binding the tenant/client/reference, canonical identity request and password-enrollment attempt. The MAS credential repository remains an interface without an approved durable production adapter, and the injected audit sink is not proven to be an atomic outbox.

Thus the current implementation does not prove recovery of a changed-password retry after DII success but before credential persistence, nor tenant-scoped concurrent single-winner credential creation and durable audit completion across instances. The proposed v0.2 design must resolve those gaps without assuming a distributed transaction or inventing a DII pending/activation endpoint.

No endpoint, status, adapter, persistence implementation, migration, runner, database product, infrastructure, secret, IAM, MTS or TradeMate resource was changed by this addendum.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. DII Identity Core remains database-free and accesses the state service only through a private IAM-authenticated API Gateway + Lambda + RDS Data API boundary. See [the selected Aurora state-authority ADR](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This product/region selection does not finalize DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment-intent persistence or privacy/recovery contracts. It does not qualify production use or extend the service to MIS + first-party.