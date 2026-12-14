# DII storage-mode parity and state contract

**Owner-approved requirement — 2026-12-14**

This document defines how DII proves that its three customer storage choices provide equal identification capability without making DII itself a database product.

## 1. Non-negotiable product invariant

A customer choosing no connected database, a customer-owned database, or Metadusk MIS must receive the same identification capability and assurance quality. Storage choice is not a product tier and must not downgrade:

- identity registration and proofing/verification;
- authentication and identity assertion validation;
- MFA enrollment, challenge and recovery;
- identity/profile lifecycle and status;
- session creation, validation, expiry and revocation;
- consent and OAuth/OIDC flows where enabled;
- audit/history and privacy-governed export/deletion;
- tenant isolation, abuse controls, signing and key rotation.

The same API semantics, verification policies, assurance levels, supported methods and synthetic conformance suite apply in all three modes. Only state custody, persistence guarantees, retention, backup and recovery responsibilities may differ.

## 2. Mode contracts

| Concern | Choice 1: standalone, no DB | Choice 2: customer-owned DB | Choice 3: MIS |
|---|---|---|---|
| Connected database | None | Customer's selected DB | Separate Metadusk MIS facility |
| DII-owned DB | Never | Never | Never |
| Identity capability | Full parity required | Full parity required | Full parity required |
| State custody | Explicit no-DB design: customer authority and/or portable user-held credentials/authenticators | Customer-controlled DB through versioned DII adapters | MIS under its own service contract |
| Schema changes | None | Customer-applied; DII verifies read-only | MIS-owned release process |
| Backup/retention | No DII durable-store claim; define credential and authority recovery | Customer responsibility | MIS responsibility under MIS contract |
| Production status | Not yet parity-qualified | TradeMate qualification outstanding | Under development; not production-ready |

## 3. Choice 1 — no-database architecture requirements

Choice 1 must not quietly turn into a database-backed service. It cannot use process-local maps as durable account, MFA, recovery, session, consent, revocation or audit state. It cannot add KV, object storage, cache, a database or another persistence vendor without a separately approved architecture decision.

The implementation must qualify a complete no-database flow. Depending on authority model, this may use:
- a customer-controlled external identity authority for delegated identity; and/or
- portable user-held cryptographic identity credentials and passkeys/authenticators, with DII-managed signing and verification for first-party identity.

The detailed protocol must define:
- how an identity is created, bound to authenticators and recovered;
- how credentials and assertions are verified and how assurance is preserved;
- how MFA challenge and recovery work without server-side secret storage;
- how account status, credential status, compromise response and revocation work;
- how sessions expire and logout/revocation are represented;
- how consent/OAuth state is handled when those protocols are enabled;
- what audit evidence exists, who holds it, and how privacy/deletion requests work;
- what happens when a user loses every portable credential or device.

Portable credentials are not a DII database, but they make the user responsible for secure custody unless an explicitly selected authority provides recovery. Stateless signed credentials and short expiry alone do not provide immediate individual revocation or durable audit history. Any proposed mechanism must state these limits and prove that the resulting behavior meets the product's required security semantics. Do not label Choice 1 production-ready until the full flow, recovery and revocation semantics pass independent conformance tests.

## 4. Choice 2 — customer-owned database

DII integrates through versioned customer adapters and schema contracts. The customer retains ownership of database infrastructure, credentials, schema/migrations, access policies, backups, retention, restore and availability. DII may check schema version and migration checksums read-only; it must not auto-apply customer migrations. Runtime access must be least-privilege, TLS-verified, tenant-scoped and concurrency-safe.

**TradeMate is the first Choice 2 customer.** It uses its existing PostgreSQL database. TradeMate remains authoritative for its users and account lifecycle; DII must not create shadow Metadusk accounts or own TradeMate passwords, MFA, recovery or deletion.

## 5. Choice 3 — MIS

MIS is a separate Metadusk storage facility, not a DII-owned database. The DII↔MIS adapter must define tenant isolation, state operations, transactional guarantees, retention, deletion, export, backup/restore, disaster recovery, key custody, service availability and audit evidence. MIS must pass the same capability-parity suite before Choice 3 can be offered. MIS is under development and is not a launch dependency for Choices 1 or 2.

## 6. Shared conformance suite

For each storage mode, run the same synthetic acceptance scenarios and compare externally observable outcomes:

1. Register and bind an identity to an approved proofing/authentication method.
2. Complete an identity verification flow and validate the resulting assertion/credential.
3. Authenticate successfully and reject invalid, expired, wrong-tenant and tampered assertions.
4. Enroll and challenge MFA; exercise recovery, replay rejection and compromised-factor replacement.
5. Update identity state and ensure status changes are reflected consistently.
6. Create, validate, expire and revoke sessions; test logout and concurrent requests.
7. Exercise OAuth/OIDC consent, one-time authorization code redemption, token expiry and revocation when enabled.
8. Produce privacy-minimised audit evidence and perform export/deletion according to the selected mode's declared custody.
9. Exercise credential loss, recovery, provider outage and signing-key rotation.
10. Verify tenant isolation, abuse/rate controls, fail-closed behavior and no hidden persistence.

Tests must include concurrency and multi-instance behavior wherever a mode claims shared or durable state. For Choice 1, tests must include fresh-process restarts and credential portability to prove that the flow does not depend on process memory. Test outputs must state what persists, where it persists, who controls it and how recovery works.

## 7. Implementation status and next engineering batches

The repository currently has database-free delegated runtime tests and a first-party ephemeral preview. Those are useful foundations, not proof of the full parity invariant. The first-party PostgreSQL account-security implementation and its staging tests do not authorize a DII-owned database and must be reconciled with the selected customer storage model.

Required engineering sequence:

- **Batch A — architecture and capability contracts:** define the no-DB credential/authority protocol, lifecycle and revocation semantics; expose explicit storage-mode and capability discovery; document data custody and recovery.
- **Batch B — implementation:** implement the three adapters behind one storage/state contract without introducing hidden persistence; preserve TradeMate's Choice 2 authority boundary.
- **Batch C — parity tests:** run the shared synthetic conformance suite against Choice 1, a customer-owned PostgreSQL test database and MIS test environment when MIS is ready.
- **Batch D — operational qualification:** validate backup/restore where applicable, credential recovery for Choice 1, signing/key rotation, tenant isolation, independent security/privacy review and customer acceptance.
- **Batch E — release:** publish and deploy only through the existing protected release workflow and explicit production approval.

No batch may claim completion based solely on documentation, unit mocks, process-local memory or CI that does not exercise the selected storage provider.

## 8. Production and infrastructure safety

No live customer identity processing is permitted until the selected mode and authority pass security and provider qualification. Do not publish an image, activate the dedicated DII tunnel, change Cloudflare routing, connect a customer database or alter AWS resources without the required explicit approval. Keep all MTS VPC, Worker, binding, routing and service resources untouched. Preserve TradeMate's existing database ownership and do not retire the old shared VPC while TradeMate RDS peering or MTS depends on it.


## 8. Runtime capability discovery

DII exposes `GET /.well-known/dii-capabilities` as a public, non-sensitive discovery document. It reports the explicitly selected storage mode, the configured identity-authority model, and runtime wiring for each capability family. It never exposes tenant identifiers, customer endpoints, credentials, key material or provider exception details.

Set `IDENTITY_STORAGE_MODE` to exactly one of:

- `standalone` — no customer database and no MIS connected;
- `customer-owned` — customer-controlled database/storage integration;
- `metadusk-mis` — the separate MIS facility, only after its release and qualification;
- unset — reported as `unselected`; DII does not infer storage mode from identity authority or the runtime profile.

Each capability is reported as `configured` or `not-configured` based on the runtime service wiring. This is an availability/configuration signal only; it does not prove correctness, durability, tenant isolation, replay resistance, recovery quality or security assurance. The document therefore reports the overall qualification status as `not-qualified` until exact-head conformance and production qualification evidence is attached for the selected mode and authority profile. MIS is always reported as not production-ready until its independent release gate passes.

The endpoint is intentionally conservative: proofing, audit/history, privacy export and key rotation remain `not-configured` until their runtime services are explicitly wired. Do not change those values to `configured` by environment flag or documentation assertion alone.
