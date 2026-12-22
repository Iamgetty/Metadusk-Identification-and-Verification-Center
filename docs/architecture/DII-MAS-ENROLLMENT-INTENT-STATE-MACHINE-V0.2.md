> **Design-only / not approved for implementation.** DII–MAS v0.1 remains normative. This proposal does not authorize a v0.2 runtime, schema, endpoint, persistence, key, database, migration or deployment. The current owner-approved matrix is eight profiles; any six-profile references below are historical.

# DII–MAS enrollment intent state machine proposal (v0.2)

**Status:** Candidate protocol design only. Not normative, not approved, and not implementation authorization.  
**Scope:** MAS-owned password enrollment intent and DII idempotent identity registration recovery.

## 1. Ownership and invariants

- MAS owns the enrollment intent, password verifier, MAS credential and MAS authentication eligibility.
- DII owns identity creation, subject identity, identity lifecycle/status and DII-side idempotency.
- MIS is not an identity registrar. MTS remains transient and outside this protocol.
- The complete idempotency key is (tenantId, clientId, registrationRequestRef) in both services.
- The canonical identity request is credential-free. Passwords, password verifiers, MFA secrets, sessions, refresh tokens, signing keys and bearer tokens never cross into DII.
- An incomplete intent is never an authentication credential.
- No transaction remains open across the MAS→DII network call; no distributed transaction is assumed.
- A DII identity without a committed enabled MAS credential is not password-authenticatable. DII lifecycle remains authoritative.

## 2. Candidate MAS intent states

| State | Meaning | Permitted next state |
|---|---|---|
| RESERVED | MAS durably fixed the full scope tuple, versioned request-binding MAC/key version, and one Argon2id verifier before DII network I/O. | COMPLETED, REJECTED, or EXPIRED_TOMBSTONED only under the rules below. |
| COMPLETED | One MAS transaction committed the DII subject binding, enabled credential, intent completion and secret-free outbox event. | Credential lifecycle is managed separately; intent remains immutable as completed. |
| REJECTED | A definitive, non-retryable DII/business validation result was recorded without exposing a subject reference. | Terminal; same tuple cannot be rebound to different content/password. |
| EXPIRED_TOMBSTONED | An approved expiry/retention policy has ended automated processing while retaining enough non-sensitive uniqueness evidence to prevent tuple reuse. | Terminal pending an explicitly approved recovery/deletion policy. |

RETRYABLE and DII_IN_FLIGHT are not durable business states in this proposal. A retryable transport/provider failure leaves the intent RESERVED. An in-flight attempt is represented by a bounded lease/claim plus a monotonically increasing fencing generation, not by holding a database transaction open.

## 3. Reservation and first-writer semantics

1. Validate tenant/client authentication context, request shape and rate limits before expensive password work.
2. Compute the candidate canonical request bytes and keyed request-binding MAC using an approved versioned contract. Do not choose a production MAC algorithm or key system in this document.
3. Generate the Argon2id verifier once. The verifier is sensitive credential data even while the intent is incomplete.
4. In one MAS-owned transaction, insert the intent under a unique tenant/client/reference tuple, fixing the MAC, key version, verifier and creation metadata.
5. A concurrent insert loser loads the winning intent. It must compare the request MAC in constant time and verify the submitted password against the winning Argon2id verifier. It must never replace either value.
6. A changed identity request or password fails closed before DII is called. Use privacy-safe generic responses and rate limits to limit password-verification oracle abuse and Argon2id resource exhaustion.

The exact order of canonical validation, Argon2id work and reservation conflict handling needs resource-exhaustion review. The protocol must not expose account existence or whether an identity already exists.

## 4. DII call lease, fencing and recovery

- A worker claims a bounded lease for a RESERVED intent and receives a monotonically increasing fencing generation. The lease is coordination metadata, not a new identity or idempotency key.
- The worker calls DII with the same tenant/client/reference tuple and credential-free canonical identity attributes.
- No MAS transaction is held while waiting for DII.
- If the lease expires, another worker may claim a higher generation and retry the same DII request. DII must return/recover the same subject for an exact retry and reject changed content without disclosing subject references.
- A worker returning with an obsolete generation cannot complete the MAS intent, even if it received a successful DII response. The current worker recovers the same DII result by retrying.
- Network timeout, process crash, response loss or unknown DII outcome leaves the intent RESERVED. Never mint a new reference, verifier or request binding to escape ambiguity.

The lease duration, heartbeat, maximum attempts, backoff, fencing storage and clock assumptions require explicit review and must not be hardcoded from this proposal.

## 5. Atomic MAS completion

After DII returns the canonical subject reference, MAS performs one local transaction that:

1. verifies the intent is still RESERVED and the worker fencing generation is current;
2. confirms the request MAC/key version and full tenant/client/reference scope still match;
3. inserts or recovers the uniquely scoped MAS credential bound to that DII subject;
4. marks the intent COMPLETED;
5. writes a secret-free outbox event with stable event/idempotency identifiers.

The transaction commits all five effects or none. MAS reports registration success only after commit. An audit/outbox delivery failure after commit is recovered by outbox replay; it must not roll back or duplicate the credential. The event must exclude password/verifier, request MAC, email/name, tokens and provider payloads unless a separately approved data-minimized event contract explicitly requires a field.

If the credential already exists, it must be proven to be the same tuple, subject and verifier-bound intent. Any conflicting binding fails closed; never overwrite an existing credential or change the intent's password.

## 6. DII-side idempotency and privacy

DII independently binds the full tenant/client/reference tuple to one identity result and the approved canonical identity-request binding.

- Exact same-content retry returns the same result to the authenticated authorized MAS caller.
- Changed-content reuse returns a privacy-safe conflict and no principal/subject reference.
- Concurrent first requests have one winner.
- DII's durable transaction must atomically commit identity state, idempotency binding and privacy-minimized audit event.
- DII must not store MAS password verifiers, passwords, MFA secrets, sessions, refresh tokens or signing private keys.
- The DII request-binding mechanism and key lifecycle are independently designed; do not assume MAS and DII share a MAC key.

DII's separate durable state-service architecture is scoped only to standalone + first-party. MIS + first-party remains unresolved and unqualified. No engine, API path, schema, topology or provider is selected here.

## 7. Terminal rejection, expiry and tombstones

- Only definitive validation/business rejection is terminal REJECTED. Timeouts, 5xx, connection failures, rate-limit backoff and ambiguous responses remain RESERVED and retryable.
- Never expire an intent while a DII request may have been sent but its outcome is unknown. Such a case requires exact DII recovery or an EXPIRED_TOMBSTONED disposition that prevents tuple reuse.
- A tuple with an unresolved or tombstoned outcome must never be silently rebound to a new identity request or password.
- Tombstone fields, retention, deletion, legal basis, cryptographic erasure, customer rights, support recovery and maximum retention require privacy/legal/operations approval.
- A terminal REJECTED intent must retain only the minimum data needed for safe replay/conflict behavior under the approved retention policy.

## 8. Authentication eligibility

A password login is eligible only when:
- MAS has a committed COMPLETED intent and an enabled credential bound to the same tenant/client/subject;
- the supplied password verifies against that committed credential;
- DII's authoritative identity lifecycle/status check passes under a separately approved freshness and outage contract.

RESERVED, REJECTED and EXPIRED_TOMBSTONED intents never authenticate. A DII identity alone does not imply an MAS credential or authentication eligibility. This proposal does not define login/session/token runtime.

## 9. Required conformance and fault-injection tests

Both repositories must consume shared versioned fixtures and prove:

1. Same tuple + same request + same password is idempotent and returns the same subject/credential result.
2. Same tuple + changed identity attributes fails before DII call.
3. Same tuple + changed password fails before DII call, including after DII success with MAS commit failure.
4. Same reference under another client or tenant is isolated.
5. Concurrent reservation creates one verifier and one request binding; losers cannot replace either.
6. Concurrent lease claims use fencing; stale workers cannot complete.
7. DII response lost after commit is recovered by exact retry.
8. MAS crashes before DII, during DII, after DII success, during completion and after completion are recoverable without duplicate credentials.
9. Credential, intent completion and outbox commit atomically; injected failure at each write leaves either all or none.
10. Outbox delivery retries do not duplicate downstream effects.
11. DII changed-content retry never leaks subject/principal references.
12. Expiry and tombstone cleanup never permit tuple reuse after an ambiguous DII outcome.
13. Wrong-password verification is rate-limited and does not expose account/identity existence.
14. Tenant/client isolation is proven under concurrent multi-instance load and process restart.

## 10. Decisions still blocking normative adoption

- Canonicalization field registry, normalization, identifier syntax and shared golden vectors.
- MAC algorithm, key custody/versioning/rotation/loss and tombstone retention.
- Exact state names and allowed transition semantics.
- Lease duration, fencing mechanism, retry/backoff and operational recovery.
- DII atomic identity/idempotency/audit transaction and privacy-safe conflict contract.
- MAS repository/transaction/outbox interfaces and credential ID migration from v0.1.
- Intent/tombstone retention, deletion, legal/privacy review and support recovery.
- Authentication lifecycle/status freshness, outage behavior and credential disable/revocation coordination.
- Multi-instance conformance, backup/restore, DR and independent security review.

## 11. Explicit non-actions

This is not an approved v0.2 contract or implementation plan. It selects no database product, schema, endpoint, HTTP method, state enum implementation, key-management service, IAM role, secret, cloud topology, migration, repository interface or runtime. It changes no v0.1 behavior and authorizes no code, tests, infrastructure, provider activation, merge or deployment. Owner authorization to merge eligible PRs does not authorize production implementation or deployment.


## 2026-12-22 status and profile reconciliation

This remains a design proposal, not a normative contract or implementation authorization. DII–MAS v0.1 remains the pinned current contract until both repositories approve a versioned successor. Do not change v0.1 routes, request/response fields, identity normalization, persistence, credential ownership or runtime based on this document alone.

The current launch matrix is eight profiles (four storage/state arrangements × two identity-authority models), with 18 checks per profile. Older six-profile references in this proposal are historical and do not narrow the current matrix. The optional DII State Authority profile is not a universal dependency. No profile is production-qualified by this document.

No database, paid service, key-management product, state authority, endpoint, migration, secret, certificate, deployment or production action is selected or authorized here. Strict incremental infrastructure cost remains USD 0.00; unknown billing is not zero. MTS remains independent.
