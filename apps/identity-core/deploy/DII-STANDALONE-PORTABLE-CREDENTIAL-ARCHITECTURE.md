# DII identity architecture and storage profiles

**Status: NOT PRODUCTION QUALIFIED**  
**Architecture decision: 2026-12-27**  
**Supersedes:** the 2026-12-18 standalone/State Authority separation only to the extent stated below.

## 1. Product and storage boundary

DII remains a database-free identity application. Customers retain three storage choices:

1. **Standalone:** no customer-owned database and no MIS selection.
2. **Customer-owned database:** the customer owns and controls the selected database.
3. **Metadusk Identity Storage (MIS):** a separately operated storage product, selected only after qualification.

The DII State Authority is a separate technical state provider, not a fourth customer storage choice. For the explicitly selected **first-party standalone** profile, DII uses the separately operated State Authority as its durable state plane. This is an explicit profile configuration, not a hidden fallback or a universal dependency. Other storage/authority combinations must not acquire this dependency implicitly.

A first-party standalone deployment that has not selected and health-checked the State Authority remains blocked from production. It must not start with process-local state and claim durable identity authority.

## 2. Authority and data ownership

- **DII** owns first-party identity authority: subject creation and binding, proofing decisions, identity lifecycle/status, organisation relationships and authorization policy.
- **DII State Authority** provides durable, tenant-isolated state for the selected profile: DII identity records and status versions, proofing decision references, idempotency/replay state, revocation state, privacy workflow state and privacy-minimised audit receipts.
- **MAS** remains independent and owns authentication credentials/verifiers, authenticators, MFA and recovery, authentication sessions/revocation, access/refresh token issuance, signing keys and JWKS. DII and its State Authority must not store MAS passwords, verifiers, MFA seeds, recovery secrets, authentication sessions, refresh tokens or MAS signing keys.
- **MIS** remains a separate storage product. The State Authority is not MIS and must not call MIS internals.
- **TradeMate** remains the authority for its own delegated users and lifecycle. DII must not create shadow TradeMate identities or assume TradeMate credentials.
- **MTS** remains separate and is outside this decision.

The State Authority stores only the minimum data required for DII identity authority. Proofing evidence documents are not copied into the State Authority; DII stores a tenant-bound evidence reference, decision, issuer, assurance level, timestamps and integrity digest according to the approved privacy contract.

## 3. State Authority service boundary

The State Authority is an authenticated service-to-service API. Its selected provider must declare and prove:
- strict tenant binding on every operation and storage key;
- versioned request/response schemas and rejection of unknown or malformed fields;
- atomic create-or-recover, lifecycle, revocation, idempotency and privacy transitions;
- cross-instance consistency and bounded status freshness;
- restart/object-recreation recovery;
- append-only, privacy-minimised audit receipts and verifiable history;
- export/deletion semantics and legally retained non-identifying audit integrity;
- capacity, availability, backup/restore, RPO/RTO, retention and data-residency controls;
- fail-closed behavior when unavailable, stale, unauthenticated or inconsistent.

The existing portable-identity State Authority API is not automatically the DII first-party identity-state contract. Its credential, holder-authenticator and session operations must not be wired into DII first-party runtime if doing so violates MAS ownership. Reuse only transport/security primitives and operations whose data ownership matches this decision. Define a separate versioned DII identity-state contract before implementation.

## 4. Profile selection and fail-closed behavior

- First-party standalone: explicitly selects DII State Authority; no customer DB or MIS; no in-memory fallback.
- First-party + customer-owned DB: uses only the customer-owned database adapter, if qualified.
- First-party + MIS: uses only the qualified MIS adapter.
- Delegated authority: the customer remains authoritative for identity creation, credentials, lifecycle and sessions. DII must not create shadow identities. State Authority is not imposed unless a separately approved delegated use case requires a specific DII-owned metadata operation.

Provider absence, version mismatch, tenant mismatch, stale state, failed health check or failed consistency proof prevents readiness and state mutation. Never silently downgrade to process memory or another provider.

## 5. Conformance requirements

Qualification must cover:
1. tenant-scoped first-party identity registration and idempotent recovery;
2. proofing-decision binding and evidence-reference integrity;
3. identity status transitions, suspension, reinstatement and deletion;
4. session/token revocation signals through the MAS-owned integration contract, without moving MAS sessions or tokens into DII storage;
5. cross-instance consistency and bounded revocation propagation;
6. audit receipt creation, inclusion/consistency verification and rollback detection;
7. privacy export/deletion and legal-retention boundaries;
8. restart/object recreation, backup/restore and recovery;
9. concurrency, replay, duplicate delivery, timeout and retry behavior;
10. tenant isolation, malformed/oversized input rejection and fail-closed outage behavior;
11. proof that no MAS credential/session/token material enters DII State Authority;
12. proof that DII application runtime has no local durable persistence or hidden fallback.

Mock tests and declared provider guarantees are useful contract checks, not production qualification. Evidence must identify the exact tested commit, provider version and runtime.

## 6. Change boundary

This architecture decision authorizes source-level contract and adapter implementation plus internal synthetic tests only. It does not authorize production deployment, Cloudflare binding or secret changes, Durable Object namespace changes, AWS resources, paid infrastructure, routes, traffic, database migrations, key changes, or MTS/TradeMate mutations. Those require separate explicit approval.

The existing deployed State Authority and its namespaces must not be deleted or repurposed during implementation. Preserve the $0 cost objective; do not create new paid witness infrastructure. Any audit-witness gap must remain explicit and fail-closed until a zero-cost design is approved and qualified.
