# DII customer deployment and storage modes

**Owner-approved architecture decision — 2026-12-14; owner clarification — 2026-12-16**

DII is a complete identity infrastructure product and remains zero-database itself. Storage is a customer-selected integration, not a DII-owned database. Storage selection is independent of identity-authority selection.

## The four technical storage/state arrangements

### 1. DII standalone — no database and no MIS

A customer may use DII without connecting a customer-owned database or MIS. This is a first-class launch choice, not a trial or a temporary fallback. DII must not add a hidden DII-managed database, Durable Object/SQLite store, KV, R2/object store, cache, process-local durable substitute, or another mandatory external state authority.

Standalone must deliver the agreed identity capabilities and assurance semantics. It remains unqualified until a design and implementation prove those semantics without violating the no-storage boundary. Do not use the superseded portable-credential/external-state-authority proposal as a workaround.

### 2. DII + customer-owned database

A customer may connect a database that the customer owns and controls. DII integrates through supported adapters and versioned contracts. The customer retains responsibility for database credentials, access policies, schema/migrations, backups, retention and availability, subject to the agreed integration contract.

TradeMate has selected this choice for its integration. Its provider integration and qualification have been confirmed by the owner; do not reopen that work absent concrete regression evidence.

### 3. DII + Metadusk Identity Storage (MIS)

A customer may select MIS as the Metadusk-managed storage option. MIS remains a separate MCS-operated storage product, not a database owned or operated by DII.

**MIS is a required selectable and qualified option in the DII launch release.** It is not a universal runtime dependency: customers using standalone or their own database must not be forced to use MIS. MIS is currently in development and must not be presented as production-ready until its real service, complete DII storage adapter, machine identity, tenant isolation, security, recovery and live conformance are qualified.

### 4. DII + State Authority (explicit opt-in)

DII State Authority is a separately operated, explicitly selected state arrangement. It is not a hidden standalone dependency or automatic fallback for any other arrangement. Its isolated signer and audit-witness path has passed synthetic qualification for signer readiness, witness readiness, receipt append and receipt verification; that evidence does not qualify the full DII identity runtime, tenant isolation, revocation, privacy operations, recovery or production traffic. A deployment selecting this arrangement must fail closed when the authority is unavailable and must pass the same complete 18-check profile conformance as every other arrangement.

## Identity authority is independent of storage

Each storage choice must work with both supported identity-authority choices:

- **First-party authority:** the Metadusk identity authority controls its own identity namespace and lifecycle.
- **Delegated authority:** the customer retains authority over its identities and credentials; DII must not create shadow accounts or assume ownership of customer credentials.

This creates eight required launch profiles:

1. standalone + first-party;
2. standalone + delegated;
3. customer-owned database + first-party;
4. customer-owned database + delegated;
5. MIS + first-party;
6. MIS + delegated;
7. DII State Authority + first-party;
8. DII State Authority + delegated.

All eight profiles must execute the same 18-check identity conformance suite. A passing synthetic matrix is not production qualification. Every profile requires real integration evidence, authenticated test provenance, security/privacy review and operational acceptance.

## Zero-database DII boundary

- DII itself remains database-free in all four technical storage/state arrangements.
- DII does not provision or operate a default DII-owned database for customer identity data.
- Standalone uses neither a customer database nor MIS and must not rely on DII State Authority or any other hidden state authority.
- Customer-owned mode connects only to the customer's selected store.
- MIS mode uses the separately operated MIS API and its published versioned contract.
- DII State Authority mode uses only the explicitly selected State Authority contract; it is never an implicit fallback.
- No mode may silently change storage providers or fall back to memory or another database.
- Every deployment and customer runbook must identify the selected storage mode and identity authority.

## Identity and authentication service boundary

DII owns identity authority, identity records and lifecycle, identity policy and authorization. The Metadusk Authentication System (MAS) owns authentication mechanisms, authenticators, authentication sessions and token services. DII and MIS integrations must use the approved versioned MAS/DII machine-identity contract; do not invent a token issuer, issuer URL, audience or shared static credential. The implementation and deployment must preserve this ownership boundary.

## Capability parity and fail-closed behavior

All four technical storage/state arrangements must provide the same agreed identification capabilities and assurance quality. Storage selection may change state custody, persistence, retention, backup and recovery responsibilities; it must not silently reduce registration/proofing, authentication, MFA/recovery, identity lifecycle, session validation/revocation, applicable OAuth/OIDC, audit/history, tenant isolation, abuse controls, privacy export/deletion or signing.

Where a mode cannot currently provide a required guarantee, it must fail closed and remain unqualified. Do not mark a capability passed based on a provider declaration, a synthetic response, a process-local cache, a Durable Object, or a test-only mock. The conformance suite and live provider tests must prove actual behavior.

The no-database standalone design is not yet proven. In particular, atomic single-use challenges and OAuth state, immediate revocation across instances, recovery/key rotation, durable audit history, and privacy export/deletion ordinarily require state. The engineering task is to define and prove complete semantics without violating the standalone boundary. DII State Authority is a separate explicit arrangement and must not be used to bypass the standalone contract.

## MIS integration status

The DII-side metadata adapter is being aligned with the MIS v1 route. That adapter alone is not the complete MIS storage mode. MIS still needs concrete operation handlers, approved machine-identity issuer/JWKS configuration, tenant-scoped persistence, credential-secret separation, audit/lifecycle/retention/export/deletion contracts, backup/restore, live conformance and operational qualification.

## Non-negotiable implementation rules

- Exactly three customer storage choices: standalone, customer-owned database, and MIS.
- Storage choice and identity authority are independent.
- All six combinations are launch profiles and must pass the same conformance requirements.
- No fourth mandatory external state authority.
- No DII-owned durable identity store or hidden persistence substitute.
- MIS is optional per customer but required as a supported, qualified choice in the DII launch release.
- Customer-owned provider qualification remains closed unless concrete regression evidence appears.
- No silent provider fallback or customer data migration between storage choices.
- No production-ready or commercial-availability claim without exact-head, live integration and operational evidence.
