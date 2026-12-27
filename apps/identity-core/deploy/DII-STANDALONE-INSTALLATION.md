> **SUPERSEDED FOR FIRST-PARTY DII LAUNCH (2026-12-27).** This guide describes the earlier portable-credential/standalone preview model. Do not use its memory-backed or generic external-authority instructions as the approved first-party production path. Follow [the canonical DII launch path](../../../docs/launch/DII-CANONICAL-LAUNCH-PATH.md), which selects the existing DII State Authority and keeps MAS independent.

# DII standalone installation status (database-independent)

**Status:** Not production-qualified.

Standalone is a first-class DII customer choice: DII itself must not own or require a database, and a customer must not be forced to connect a customer database or MIS.

**The current memory-backed standalone runtime is only a development/CI preview. It is not the approved production implementation.** Process-local identity, MFA, recovery, session, OAuth, revocation and audit state disappears on restart and cannot provide the required cross-instance guarantees. Do not use it for production identity processing.

## Approved target architecture

See [portable credential and state-authority model](DII-STANDALONE-PORTABLE-CREDENTIAL-ARCHITECTURE.md).

- DII signs and verifies portable, holder-bound identity credentials with its managed signing provider.
- Users hold their credentials and passkey/authenticator private keys. DII never receives or stores private key material, passwords, MFA secrets or recovery secrets.
- A separately selected external state authority provides durable credential status, atomic challenge consumption, recovery/key rotation, revocation, OAuth/OIDC state where enabled, and append-only audit receipts.
- That authority is not a DII-owned database. It may be customer-operated or another explicitly approved authority. MIS may implement this contract later but is not required for Choices 1 or 2.
- Without a qualified authority, the standalone first-party profile cannot claim immediate individual revocation, recovery, audit history or full capability parity. It must fail production qualification rather than silently substitute process memory.

Delegated standalone deployments use the customer's identity authority for account lifecycle, durable state and revocation; DII must not create shadow accounts.

## Current preview

The existing `IDENTITY_PERSISTENCE=memory` profile may be used only for isolated development/CI experiments. It is non-durable and single-process. It does not prove credential portability, recovery, revocation, audit retention, multi-instance safety or parity.

Do not:
- publish or deploy this preview as a production identity service;
- run multiple replicas or autoscaling;
- claim durable account recovery, cross-instance revocation or retained audit history;
- enable OAuth/OIDC capabilities whose durable state provider is not configured;
- silently fall back to memory when an external authority is unavailable.

## Production gate

Production standalone remains blocked until all of the following are implemented and qualified:

1. A real portable credential issuer/verifier using the managed DII signer and holder-bound passkeys.
2. A real state-authority adapter satisfying `portable-identity-credential-authority-contract.mjs`.
3. Atomic challenge consumption, recovery, key rotation and immediate revocation across DII instances.
4. Audit receipts, privacy export/deletion and OAuth/OIDC state semantics where enabled.
5. Shared six-cell conformance evidence, including fresh-process restarts and credential portability.
6. Independent security/privacy review and explicit release approval.

No DII database, hidden KV/cache/object store or process-local durable-state substitute may be introduced to make the mode pass. No production image publication, routing, tunnel activation or live identity processing is authorized by this document.
