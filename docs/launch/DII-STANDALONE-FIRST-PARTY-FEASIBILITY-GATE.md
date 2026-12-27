# DII Standalone + First-Party Authority Feasibility Gate

Status: architecture direction approved; implementation and qualification pending  
Target: database-free DII runtime with explicitly selected DII State Authority  
Related decision: [ADR — first-party standalone through DII State Authority](../architecture/ADR-DII-FIRST-PARTY-STATE-AUTHORITY.md)

## Approved direction

The first-party standalone runtime will use the separately operated DII State Authority as its explicit durable state provider. DII remains the identity authority and application runtime; the State Authority is a separate technical persistence plane. This does not create a fourth customer storage choice and does not make State Authority a hidden dependency of every DII deployment.

The three customer storage choices remain:
1. Standalone — no customer-owned database and no MIS selection.
2. Customer-owned database.
3. Metadusk Identity Storage (MIS), when separately qualified.

For the first-party standalone profile only, the deployment must explicitly select the DII State Authority provider. A missing or unhealthy provider fails closed. It must never fall back to process memory, a customer database, MIS, or another hidden persistence service.

## Ownership boundaries

- DII owns identity authority: subject creation and binding, identity status, proofing decisions, organisation relationships, and authorization policy.
- The DII State Authority owns durable state for the explicitly selected profile: identity records and lifecycle state, proofing decision references, revocation/status versions, idempotency, privacy workflow state, and privacy-minimised audit receipts.
- MAS remains an independent authentication product. MAS owns authentication credentials/verifiers, authenticators, MFA/recovery, authentication sessions/revocation, access/refresh token issuance, signing keys and JWKS. DII State Authority must not store MAS secrets or token material.
- The State Authority must not become a general credential vault. It may store only the minimum opaque references and status metadata required for DII identity authority and its audit/recovery guarantees.
- TradeMate and MTS remain separate. No shadow TradeMate identities, credential migration, or MTS changes are permitted.

## Required implementation properties

1. Versioned, authenticated, tenant-bound service contract with strict operation schemas, bounded request/response sizes, no redirects, and explicit timeout behavior.
2. Atomic identity registration/recovery, status changes, revocation, idempotency and privacy-state transitions.
3. Cross-instance consistency and restart/object-recreation recovery.
4. Proofing decisions are bound to immutable identity and tenant references; evidence documents remain outside the State Authority unless a separately approved data contract explicitly requires otherwise.
5. Revocation and suspension take effect within a documented bounded freshness SLA; stale or unavailable authority fails closed.
6. Audit receipts are append-only, privacy-minimised and verifiable. Any independent witness requirement must be satisfied without introducing unapproved paid infrastructure.
7. Export/deletion semantics distinguish erasable identity state from legally retained, non-identifying audit integrity evidence.
8. Backup/export, restore, RPO/RTO, retention, data residency, capacity and operational ownership are specified and exercised.
9. No passwords, password verifiers, MFA seeds, recovery secrets, holder private keys, MAS sessions, refresh tokens, or MAS signing keys are stored by DII State Authority.
10. No DII-owned database, hidden KV/R2/DO sidecar, process-local durable substitute, or silent provider fallback is introduced into the DII application runtime. The separately selected State Authority remains a distinct service.

## Delivery sequence

- Define and freeze the State Authority v1 service contract and the DII provider adapter.
- Map existing operations to DII-owned identity/lifecycle/proofing state versus MAS-owned authentication state. Do not reuse the portable-credential contract as a shortcut where it would move authentication credentials or sessions out of MAS.
- Implement DII identity, organisation, proofing-reference, lifecycle, privacy and audit operations behind the provider interface.
- Add contract, schema, tenant-isolation, concurrency, idempotency, restart, replay, revocation, deletion/export and failure-injection tests.
- Integrate the first-party standalone runtime with explicit provider selection and health/readiness checks.
- Qualify the exact deployed State Authority and DII image before any production cutover.

## Qualification gate

The profile remains unqualified until real provider/runtime conformance proves the required properties above. Unit tests, mocked State Authority responses, a Worker binding, a Durable Object namespace, or declared guarantees are not qualification evidence.

No production deployment, Worker binding/secret change, namespace mutation, route or traffic change, database operation, key change, or MTS mutation is authorized by this architecture approval. Any such change requires its own explicit approval. Independent security/privacy assessment and formal operational approvals remain post-launch obligations under the current launch plan; this does not waive internal technical qualification.



## Implementation progress — 2026-12-27

The State Authority's DII identity-state contract and the MAS-to-DII registration/lifecycle linkage are implemented in source and merged:

- PR #537 / merge `cfa4cb842727840d89da711a076b9e96dab5d90c`: tenant-scoped identity-state operations, proofing reference binding, lifecycle outbox, privacy-aware export/deletion, and audit receipts.
- PR #538 / merge `cc16e0acf8956ab721ed9a296ba70f123a099d51`: atomic MAS registration-to-DII identity linkage, common subject reference, legacy registration backfill, status propagation into MAS principal resolution, lifecycle acknowledgement, and replay-safe deletion.

PR #538's required CI and DII-specific qualification workflows passed. This validates the tested source paths; it does not establish production deployment or a live authenticated MAS principal/revocation transport.

### Remaining engineering integration

1. Wire the versioned DII State Authority client into the explicitly selected first-party standalone runtime, without enabling process-local identity/session persistence or silently falling back to PostgreSQL, MIS, or another store.
2. Define and implement the authenticated MAS principal verification contract consumed by DII. DII must not create local passwords, issue MAS tokens, or accept caller-supplied trust assertions as production authentication.
3. Connect lifecycle outbox delivery to the independently operated MAS revocation consumer with tenant/principal binding, retry/idempotency, acknowledgement, and bounded freshness semantics.
4. Add end-to-end synthetic tests across the real adapter boundary, including restart/recovery, wrong-tenant rejection, stale principal rejection, replay, provider outage, export/deletion, and cleanup.
5. Keep the runtime fail-closed until these integration checks pass; then update the per-profile conformance evidence without promoting any profile absent real provider qualification.

No production deployment, Worker binding/secret change, namespace mutation, route/traffic change, database operation, key change, or MTS mutation is authorized by this progress record.
