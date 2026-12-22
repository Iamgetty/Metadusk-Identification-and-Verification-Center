> **Design-only / not approved for implementation.** DII–MAS v0.1 remains normative. This proposal does not authorize a v0.2 runtime, schema, endpoint, persistence, key, database, migration or deployment. The current owner-approved matrix is eight profiles; any six-profile references below are historical.

# DII–MAS registration applicability and v0.2 design questions

**Status:** Architecture/design note only; not an approved API contract or implementation plan.  
**Date:** 2026-12-17  
**Related PRs:** DII #278 (state-authority architecture), DII #277 (registration readiness/signature prototype), MAS #11 (signature prototype).  
**Scope:** Registration ownership, six-profile applicability, and the cross-service recovery boundary.

## 1. Purpose

The DII–MAS v0.1 contract defines a credential-free person-registration request from MAS to DII. It does not, by itself, define a complete registration workflow, select a registrar for every DII storage/authority profile, or make DII identity creation and MAS credential persistence atomic.

This note reconciles the current owner decisions and records the remaining design questions. It does not change v0.1, add endpoints or statuses, select a persistence product, or authorize implementation.

## 2. Binding ownership boundaries

- **DII** owns identity records and immutable subject references, identity lifecycle/status, proofing and verification decisions, organisation relationships, authorization policy, and identity audit semantics.
- **MAS** owns password verifiers, passkeys, MFA factors, authentication challenges, authentication sessions, refresh tokens, token issuance/signing/validation/revocation, and MAS authentication audit events.
- **MIS** stores only approved non-secret metadata/protocol state. It is not an identity authority or credential store.
- **MTS** remains a separate transient, zero-database trust service.
- **Delegated customer identity provider/application** remains authoritative for customer-managed account creation, password verification, account lifecycle and sessions under its own versioned contract.
- **Customer-owned database mode** remains customer-controlled. It is not a Metadusk-operated database.
- **Standalone + first-party DII** has an owner-approved-in-principle direction for a separately operated Metadusk durable identity-state service. DII Identity Core remains database-free and calls that service through a narrow authenticated API. The service is a durable transaction/state authority, not a second customer-facing IdP.

No service may create a shadow identity or credential authority, silently fall back to another store, or infer ownership from the selected storage provider alone.

## 3. Registration applicability across the six profiles

The v0.1 MAS registrar message must not be treated as universally applicable merely because a profile appears in the storage-mode matrix.

| Storage mode | Identity authority | Delegated authority | First-party authority |
|---|---|---|---|
| Standalone / no connected DB | Identity provider selected by authority mode | Customer provider owns registration. DII must not create a shadow identity. MAS v0.1 password enrollment is not applicable unless a separate customer-authorized credential/federation contract is approved. | DII registrar is the target logical boundary. The approved-in-principle Metadusk state service is the durable state authority for this profile only. Not implemented or qualified. |
| Customer-owned DB | Customer-controlled DB/provider integration, with DII retaining its documented logical policy role | Customer application/provider owns registration and credentials. MAS must not create a competing password authority. | A credential-free DII registrar could be implemented over the optional customer-owned identity adapter, but the current inspected route/provider contracts do not expose the v0.1 registrar semantics. Not qualified. |
| Metadusk MIS | MIS is metadata/protocol storage only; identity authority remains separate | Customer provider owns registration; MIS cannot become the registrar or credential authority. | Unresolved. The standalone + first-party state-service approval does not extend to MIS + first-party. MIS cannot be used as a substitute identity authority. |

**Interpretation:** The v0.1 MAS-to-DII registration flow is a candidate for first-party identity registration only, and even there it is not yet implemented or qualified. For delegated profiles, the customer remains authoritative; do not call the MAS password-registration service unless the customer has explicitly delegated the relevant credential authority through a separately versioned and reviewed contract. For customer-owned DB + first-party, the registrar capability is a missing adapter/contract, not permission to route MAS through the legacy password-bearing DII route. MIS + first-party remains unresolved.

The table is an architecture applicability analysis, not evidence that any cell passes conformance. All six cells remain unqualified for the MAS v0.1 atomic `registrationRequestRef` operation.

## 4. Existing v0.1 boundary

The pinned v0.1 registration request contains tenant/client context, `principalType: person`, `registrationRequestRef`, email and display name. It deliberately excludes password material and credential verifiers. Its DII outcomes include `created`, `already_processed`, `conflict` and `rejected`; successful exact retries must return the same canonical principal/subject references, while conflict/rejected outcomes must not disclose those references.

The v0.1 contract does not define:
- A durable MAS enrollment-intent record before the DII call.
- A cross-service pending/active/complete state machine.
- A DII operation that completes or activates a pending identity after MAS credential commit.
- A distributed transaction across DII identity state and MAS credential persistence.
- Production service transport, endpoint path, concrete registrar adapter or persistence implementation.

Do not invent these capabilities in an adapter or route. Any change to the request/response schema, lifecycle states or operations requires an explicitly versioned contract and compatibility review.

## 5. MAS orchestration source gap

The current MAS `IdentityRegistrationService` is an injected internal foundation, not an HTTP endpoint or production-ready workflow. Its current sequence calls the DII registrar first, then looks up or creates a MAS credential record, and finally appends an audit event.

The inspected implementation does not first persist a durable enrollment intent that binds the tenant, client, registration reference, canonical identity request and password-enrollment attempt before calling DII. The credential repository remains an interface with no approved durable production adapter. The audit sink is injected and is not shown to be an atomic transactional outbox with the credential record.

Consequently:
- DII exact-retry semantics are necessary but do not alone make the cross-service workflow recoverable.
- If DII succeeds and MAS credential persistence fails or the process crashes, recovery depends on retrying the same stable reference and DII returning the same identity references.
- The current source does not prove that MAS can reject a changed password/request after DII success but before a credential record exists.
- The current source does not prove atomic tenant-scoped uniqueness, concurrent single-winner credential enrollment, or durable audit completion across independent MAS instances.
- The code must not be wired to the current DII `POST /v1/identities` route: that legacy route forwards to a password-bearing DII identity service and does not invoke the credential-free v0.1 registrar pipeline.

These are source-level gaps, not a claim that a production MAS persistence implementation exists elsewhere.

## 6. Required v0.2 design decisions before integration

A versioned DII–MAS registration workflow must resolve, at minimum:

1. **Applicability:** Which first-party profiles use MAS-managed credentials, and what explicit protocol applies to delegated customer identities?
2. **Enrollment intent:** Whether MAS must durably reserve `(tenantId, clientId, enrollmentRequestRef)` before the DII call, including a canonical request binding and safe password-retry semantics.
3. **DII idempotency:** How DII atomically binds `(tenantId, clientId, registrationRequestRef)`, canonical identity content, identity record and identity audit event; same-content retry, changed-content conflict, duplicate detection, concurrent winner and restart recovery.
4. **Activation semantics:** Whether a DII identity is independently active while it has no MAS credential, or whether a new pending/complete DII lifecycle operation is required. Do not assume a pending state or completion endpoint.
5. **MAS credential commit:** How MAS atomically creates/recovers a tenant- and subject-bound credential from a durable intent, including concurrent uniqueness and exact retry.
6. **Crash recovery:** Defined behaviour after every network, persistence and audit boundary, including ambiguous timeouts. Reconcile by stable references; do not destructively compensate on an unknown outcome.
7. **Authentication gate:** MAS must not authenticate a principal without a committed active credential and authoritative DII subject/lifecycle status. A pending enrollment must never become an authentication success.
8. **Audit and privacy:** Secret-free, tenant-bound events; no password, verifier, token or raw proofing payload in DII; retention/deletion and reconciliation rules.
9. **Compatibility:** Versioned schemas, error mapping, timeouts, retry budgets, deadlines, duplicate semantics, rollout and rollback without dual-writing credentials.
10. **Conformance:** Real multi-instance tests for exact retry, changed-content reuse, concurrent duplicate requests, process restart, ambiguous responses, DII outage, MAS repository outage, and audit failure.

The design must not assume a distributed database transaction between DII and MAS. Each service commits only the state it owns, with a recoverable protocol across the boundary.

## 7. Candidate recovery shape — not approved

The following is a discussion sequence, not an approved state machine or endpoint design:

1. MAS validates the request and establishes a stable enrollment reference.
2. MAS durably records an enrollment intent and request binding in MAS-owned persistence before making the DII request.
3. MAS sends a credential-free v0.1-compatible identity registration request to the selected first-party DII registrar.
4. DII atomically creates or recovers the identity and its request-reference binding in the selected identity authority.
5. MAS atomically commits or recovers the password credential against the immutable DII subject reference and the original enrollment intent.
6. MAS returns success only after the credential and required audit state are durably confirmed.
7. Retry/reconciliation resumes from durable references and verifies that the request content matches the original intent.

Open design question: whether DII identity lifecycle needs an explicit pending/activation transition, or whether an identity without an active MAS credential is simply not authenticatable because MAS has no credential to validate. The answer must preserve DII's authority over identity lifecycle and must not make MAS the identity authority. If explicit activation is required, it needs a new versioned DII–MAS contract; it is not present in v0.1.

## 8. Explicit non-actions and gates

This note does not:
- Add or change an API endpoint, route, schema, status, event, adapter or runtime.
- Select a database product, service topology, region, API path, key-management service, IAM role or secret.
- Authorize a customer database connection, Metadusk state-service provisioning, provider activation or deployment.
- Change MIS or MTS ownership, or any TradeMate infrastructure.
- Qualify any of the six profiles or approve production use.

The separately operated Metadusk identity-state service remains an approved direction in principle for standalone + first-party only; its database product and implementation remain unselected. MIS + first-party remains unresolved. MAS durable credential persistence and the DII–MAS v0.2 recovery contract remain unimplemented. Independent security review and explicit implementation/production approvals remain required.


## 9. Additional MAS source and contract drift found during continuation

A direct comparison of MAS `packages/credentials/src/credential-repository.mjs`, its package tests, `packages/authentication/src/identity-registration-service.mjs`, and `docs/CREDENTIAL-REPOSITORY-CONTRACT.md` found two additional items:

1. The implementation's canonical credential record includes `enrollmentRequestRef`, and the repository port exposes `findPasswordCredentialByEnrollmentRequest`. The current credential repository documentation's canonical record list and required operations do not include those fields/operations. The documentation is behind the implementation and should be reconciled in a separate MAS documentation change.
2. The current registration unit tests prove that a changed password is rejected after a credential record already exists. They do not simulate the critical failure window where DII has successfully created/recovered the identity but MAS credential persistence fails before any credential record exists. On retry, the current code calls DII again, receives the same identity reference, finds no MAS credential, and can create a verifier from the newly supplied password. Therefore the current tests do not prove password binding across that failure window.

This reinforces the need for a durable MAS enrollment-intent record written before the DII call, with tenant/client/reference uniqueness and a request binding that prevents a changed-password retry from claiming an already-created DII identity. The exact representation and recovery semantics require a versioned design; do not persist raw passwords, add an unreviewed password-derived digest, or implement a guessed state machine.

No MAS code, tests, documentation, endpoint, persistence adapter or production resource was changed by this finding.


## 10. MAS pre-DII durable enrollment-intent proposal — 2026-12-17

A companion MAS architecture proposal, `MAS-DURABLE-ENROLLMENT-INTENT-AND-REGISTRATION-RECOVERY.md`, now records a candidate solution to the retry failure window identified in sections 6 and 9. It is a design proposal only, not an approved v0.2 contract.

### Candidate invariant

Before MAS calls DII, MAS durably reserves the enrollment under the full `(tenantId, clientId, enrollmentRequestRef)` scope and binds that attempt to the canonical identity request plus an MAS-generated Argon2id password verifier. An exact retry verifies the original request binding and submitted password against the stored verifier; a changed identity or password fails closed before another DII call. The verifier is never replaced by a retry and is never sent to DII.

The binding for identity attributes should use a keyed MAC over a deterministic canonical request representation, not an unkeyed hash of low-entropy email/name fields. Key custody, key-versioning and rotation remain unresolved. The Argon2id verifier is sensitive MAS credential data even while the intent is incomplete.

### Candidate sequence

1. MAS validates input and generates the Argon2id verifier once.
2. MAS atomically creates or recovers a durable enrollment intent and its keyed identity-request binding before network I/O.
3. MAS sends the existing credential-free v0.1 identity request to DII.
4. DII creates or recovers its identity using its own state authority.
5. MAS atomically binds the returned subject reference, creates/recovers the credential, completes the intent and writes a secret-free audit/outbox event in MAS-owned durable state.
6. Completion is returned only after the MAS transaction commits. If DII or MAS has an ambiguous failure, the same durable intent and DII reference are retried; no new password verifier or identity request is minted.

This model avoids requiring a DII pending/activation status solely to protect password registration. An identity may exist in DII before an MAS credential exists, but it is not password-authenticatable without a committed enabled MAS credential. DII lifecycle remains authoritative. If a product requirement needs a cross-service pending identity lifecycle, it must be designed and versioned separately.

### Newly identified scope mismatch

The DII registrar scope is tenant + client + request reference, while the current MAS credential lookup port accepts tenant + request reference only. The v0.2 contract must either make references tenant-wide unique and enforce that rule everywhere, or extend MAS enrollment uniqueness/lookup to include client ID. The preferred proposal is to align the full tenant/client/reference tuple across both services. No repository interface has been changed.

### Required qualification

The candidate requires a durable MAS enrollment-intent transaction, tenant/client-scoped uniqueness, safe verifier handling, keyed request-binding lifecycle, exact retry, changed-password and changed-identity rejection, multi-instance concurrency, process-restart recovery, DII response-loss recovery, atomic credential + intent + outbox commit, cleanup/tombstone policy and independent security review.

No endpoint, HTTP method, state enum, physical schema, database, topology, key-management service, IAM, secret, migration, adapter, test, runtime or deployment is selected or authorized by this proposal.


## 11. MAS enrollment-intent threat model and review criteria — 2026-12-17

The companion MAS proposal now includes a threat model and decision register covering the incomplete-intent Argon2id verifier, tenant/client/reference replay, changed-identity reuse, concurrent first-request races, DII response loss, MAS crash recovery, password-verification oracle risk, Argon2id resource exhaustion, keyed-MAC rotation/key loss, privacy retention and tombstone cleanup.

Important cross-service constraints:
- Align idempotency on the full tenant + client + request-reference tuple unless both contract owners explicitly approve and enforce another globally unique scope.
- DII and MAS must share versioned canonicalization rules and golden test vectors for the identity content used in the registration binding.
- If only a keyed MAC is retained, old MAC verification keys may need to remain available for the lifetime of unresolved intents and idempotency tombstones. Key loss must fail closed; no unkeyed-hash fallback is permitted.
- MAS must not hold a database transaction open during the DII network call. Intent reservation commits before the call; credential + completion + outbox commit after DII returns a canonical result.
- An incomplete intent is never an authentication credential. A DII identity without a committed enabled MAS credential is not password-authenticatable; DII lifecycle remains authoritative.

See MAS PR #13, `docs/architecture/MAS-DURABLE-ENROLLMENT-INTENT-AND-REGISTRATION-RECOVERY.md`, sections 10 and 11. This threat model is still a proposal. It does not select a MAC algorithm, key-management system, database, schema, endpoint, state enum or operational topology, and does not authorize implementation.


## 12. Verified MAS v0.1 source mismatch — client scope

A source-level audit of MAS main confirms the v0.1 implementation currently looks up and enforces enrollment uniqueness using only tenantId + enrollmentRequestRef. The DII registrar request and response bind tenantId + clientId + registrationRequestRef. MAS validates and sends clientId to DII, but omits it from its credential lookup and deterministic credential-ID derivation.

This is a concrete cross-service scope mismatch. Two clients in one tenant reusing the same registration reference can collide in MAS even though DII scopes the request by client. The proposed v0.2 protocol must align both sides on the full tenant + client + request-reference tuple. The companion MAS #12 documentation now states that the existing port remains v0.1-only and that v0.2 requires a coordinated contract, record, uniqueness, identifier and migration change. MAS #13 now records the source audit, including the pre-DII verifier gap and non-transactional audit-sink boundary.

Do not change the DII v0.1 contract to match the narrower MAS implementation. Do not silently add client scope to only one repository method. A coordinated v0.2 contract and cross-repository conformance vectors must define the complete tuple before any implementation.


## 13. Joint v0.1 → v0.2 protocol delta

MAS PR #13 now records the proposed cross-repository delta:

- v0.1 currently calls DII before MAS persists the password verifier. v0.2 would durably reserve the MAS Argon2id verifier and keyed identity-request binding first.
- v0.1's DII request already carries tenant, client and registration reference; current MAS persistence omits client scope. v0.2 must use the complete tuple end-to-end.
- v0.1 exact-retry semantics remain the compatibility baseline; v0.2 must pin the processing semantics and schema/version explicitly rather than reinterpret v0.1 in place.
- DII continues receiving credential-free identity attributes. The MAS verifier and intent never cross into DII.
- No DII pending/activation operation is required solely for password enrollment. A DII identity without a committed enabled MAS credential is not password-authenticatable; DII remains lifecycle authority.
- MAS must commit credential binding, intent completion and its secret-free outbox event atomically after DII returns the canonical identity result.

The v0.2 canonicalization specification remains unresolved. Both repositories must agree on UTF-8 encoding, Unicode normalization, email trimming/case semantics, display-name whitespace behavior, field inclusion/order, null/omitted semantics and scope encoding, with shared golden vectors. The current MAS email/display-name normalization is implementation evidence only, not a normative cross-service standard.

See MAS PR #13 section 12. This delta is design-only; do not alter the pinned v0.1 schema or runtime until the v0.2 contract is jointly approved.


## 14. Shared canonicalization proposal — 2026-12-17

A new companion design note, DII-MAS-REGISTRATION-CANONICALIZATION-V0.2.md, proposes a versioned typed/length-prefixed UTF-8 framing structure for shared DII/MAS request binding. It deliberately leaves email normalization, display-name normalization, identifier syntax and MAC/key lifecycle unresolved pending joint contract-owner decisions. The proposal includes a shared golden-vector test matrix and rejects implementation-derived expected values.

This is not a normative v0.2 contract. The current MAS email lowercasing/trimming behavior is not promoted to a cross-service rule, and no v0.1 behavior or runtime is changed. Both repositories must agree on the field registry, normalization rules, canonical bytes and MAC test vectors before implementation.


## 15. Candidate v0.2 enrollment-intent state machine — 2026-12-17

Added companion design note DII-MAS-ENROLLMENT-INTENT-STATE-MACHINE-V0.2.md. It defines candidate MAS states RESERVED, COMPLETED, REJECTED and EXPIRED_TOMBSTONED; treats DII calls as retryable work under a bounded lease/fencing generation; requires exact DII retries after ambiguous outcomes; and requires one MAS transaction for subject binding, credential, intent completion and secret-free outbox.

The note also specifies DII-side exact-retry/changed-content privacy semantics, authentication eligibility, tombstone constraints and fault-injection tests. All states and mechanisms remain proposals; no enum, endpoint, schema, lease implementation, repository port, migration or runtime has been approved.


## 16. DII/MAS normalization parity findings — 2026-12-17

Direct source inspection confirms DII's current identity semantics and a raw-input acceptance mismatch with MAS. DII trims and lowercases email, validates its current address pattern, and trims displayName while rejecting U+0000–U+001F and U+007F. MAS currently requires both fields to be pre-trimmed, lowercases email, and does not reject the same displayName controls. DII's email pattern also needs a separate explicit control-character guard before it is safe to promote unchanged.

The canonicalization companion note records the exact source behavior and a candidate v0.2 parity policy. This is not an approval to change v0.1 or runtime validation. The v0.2 policy, Unicode-version behavior, malformed-surrogate handling and golden vectors remain joint owner decisions.


## 2026-12-22 status and profile reconciliation

This remains a design proposal, not a normative contract or implementation authorization. DII–MAS v0.1 remains the pinned current contract until both repositories approve a versioned successor. Do not change v0.1 routes, request/response fields, identity normalization, persistence, credential ownership or runtime based on this document alone.

The current launch matrix is eight profiles (four storage/state arrangements × two identity-authority models), with 18 checks per profile. Older six-profile references in this proposal are historical and do not narrow the current matrix. The optional DII State Authority profile is not a universal dependency. No profile is production-qualified by this document.

No database, paid service, key-management product, state authority, endpoint, migration, secret, certificate, deployment or production action is selected or authorized here. Strict incremental infrastructure cost remains USD 0.00; unknown billing is not zero. MTS remains independent.
