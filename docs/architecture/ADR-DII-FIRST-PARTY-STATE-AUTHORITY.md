# ADR: First-party standalone DII state through the optional State Authority

**Status:** Owner-approved direction; implementation and production qualification pending  
**Date:** 2026-12-27  
**Scope:** DII first-party standalone profile only

## Context

DII must remain database-free as an application and must retain first-party identity authority. The current standalone runtime is process-local and explicitly non-durable; it cannot safely provide identity lifecycle, proofing references, revocation, privacy workflows or audit history across restarts and instances.

A separately operated DII State Authority already exists as a technical service boundary. Using it for the first-party standalone profile resolves the durable-state requirement without introducing a DII-owned database or a customer PostgreSQL dependency. This is not a fourth customer storage choice and does not make the State Authority a universal dependency.

## Decision

The first-party standalone profile will explicitly select the DII State Authority as its durable state plane. DII remains the identity authority and owns identity policy and lifecycle decisions. The State Authority stores and serves only the minimum tenant-bound durable state needed to enforce those DII decisions.

The customer-facing storage choices remain standalone, customer-owned database and optional MIS. State Authority is a separate technical arrangement, selected explicitly for first-party standalone. It is never silently enabled for delegated or other storage profiles.

## Ownership boundaries

- DII owns first-party identity records, subject binding, proofing decisions, organisation relationships, lifecycle and authorization policy.
- State Authority owns durable persistence mechanics for the selected profile: tenant-scoped identity state, proofing decision references, idempotency/replay state, revocation/status versions, privacy workflow state and privacy-minimised audit receipts.
- MAS remains independent and owns credentials/verifiers, authenticators, MFA/recovery, authentication sessions/revocation, token issuance, signing keys and JWKS.
- DII State Authority must not persist MAS credentials, password verifiers, MFA seeds, recovery secrets, MAS sessions, refresh tokens or MAS signing keys.
- Proofing evidence documents remain at their approved evidence owner; State Authority receives only tenant-bound references and integrity metadata.
- TradeMate remains authoritative for its delegated users. MTS is outside scope.

## Contract and implementation rules

1. Define a new versioned DII identity-state contract. Do not assume the existing portable-identity credential contract is a compatible substitute; it includes holder credential/authenticator and session operations that may violate the MAS ownership boundary.
2. Require authenticated service-to-service calls, explicit authority/tenant binding, strict schemas, bounded payloads, timeouts, no redirects, idempotency keys and replay protection.
3. Provide atomic identity create-or-recover, lifecycle, revocation metadata, proofing-reference binding, privacy workflow and audit operations.
4. Prove cross-instance consistency, restart/object-recreation recovery and bounded status freshness.
5. Fail closed on unavailable, stale, mismatched or unqualified state. Never fall back to process memory, customer DB, MIS or another hidden provider.
6. Implement contract and adapter tests for concurrency, tenant isolation, retries, replay, lifecycle, revocation, proofing references, privacy export/deletion, audit integrity and fault injection.
7. Preserve the existing State Authority Worker/namespace. Do not mutate production bindings, secrets, routes, namespaces or traffic as part of source work.
8. Do not provision paid infrastructure. Preserve the $0 objective; an unresolved independent audit-witness requirement remains an explicit qualification gap and cannot be bypassed.

## Consequences

- The DII application remains database-free; durable state is isolated behind a separately selected service.
- First-party standalone can be qualified without customer-owned PostgreSQL, but only after the new DII-owned contract and live provider pass conformance.
- Existing portable-identity credential APIs must be carefully separated from DII identity authority and MAS authentication ownership.
- This decision does not itself establish production qualification or authorize cutover.
- Independent assessments and formal operational approvals remain post-launch obligations as previously agreed; internal technical conformance and safe engineering checks remain pre-launch work.

## Explicitly not authorized

No production deployment, Worker binding/secret update, namespace mutation, route or traffic change, AWS resource creation, paid service, database operation, signing-key change, MTS mutation or TradeMate credential/lifecycle mutation.
