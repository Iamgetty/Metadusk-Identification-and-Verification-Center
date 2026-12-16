# DII standalone identity architecture — design status

> **Architecture status correction — 2026-12-16 (authoritative).** This file's earlier design requiring an external state-authority API as a prerequisite for standalone is superseded and is not an approved product architecture. DII has exactly three mutually exclusive customer-selected storage modes: (1) standalone with no customer database and no MIS, (2) customer-owned database, or (3) MIS. There is no fourth mandatory storage/service option. Standalone must not silently depend on a DII-operated database, Durable Object/SQLite, KV, cache, signer-side registry, customer database, MIS, or an unapproved external state authority. The three modes must deliver the same agreed core identity capabilities, with storage ownership and operational responsibility differing by mode. The existing portable-credential/external-authority material below is retained as a historical technical proposal only; it must not be wired into standalone or used to claim parity. The standalone implementation remains unqualified until a replacement design demonstrates the required lifecycle, replay prevention, recovery, OAuth/OIDC, revocation, privacy and audit semantics without violating the standalone boundary.

## Historical proposal — not approved for standalone implementation


**Status:** architecture/contract implementation started; not production-qualified.

## 1. Boundary

DII remains database-free. The standalone first-party model uses a portable, holder-bound identity credential signed by DII's managed signing provider. The credential is held by the user and proves possession of a passkey/authenticator private key. DII never receives or stores the private key, password, recovery secret or authenticator secret.

A portable credential is not, by itself, a complete identity system. Stateless signed credentials and short expiry cannot provide immediate individual revocation, single-use challenge enforcement, recoverable key rotation or durable audit history. A process-local map is not an acceptable substitute.

Therefore a production standalone first-party deployment requires an explicitly configured external state authority/API. This authority is not a DII-owned database. It provides durable credential status, atomic one-time challenge consumption, recovery/key rotation, revocation, OAuth/OIDC state where enabled, and append-only audit receipts. It may be customer-operated or another separately approved authority. MIS may implement this contract in the future, but MIS is not required for Choices 1 or 2.

The existing memory-backed standalone preview does not satisfy this model and must remain blocked from production qualification.

## 2. Portable credential profile

The signed credential uses DII's managed signing provider and contains only the minimum identity and assurance claims:

- issuer, subject, tenant, audience, credential ID and key ID;
- issue/not-before/expiry timestamps and unique token ID;
- holder confirmation containing the public JWK only;
- proofing/verification reference, assurance level and authentication methods;
- credential status reference/version and policy version.

The credential must not contain a password, private key, MFA secret, recovery secret, raw proofing document or unnecessary personal data.

The holder proves possession by signing a fresh, tenant- and credential-bound challenge with a registered authenticator. DII validates the signature against the public key bound into the credential. The state authority atomically consumes the challenge so a captured assertion cannot be replayed.

## 3. Authority responsibilities

| Capability | DII | User-held credential/authenticator | External state authority |
|---|---|---|---|
| Credential issuance/signing | Signs with managed Ed25519 provider | Holds issued credential | Records credential ID and status |
| Proof of possession | Verifies challenge signature | Holds private key; signs challenge | Issues and atomically consumes challenge |
| Identity proofing | Validates approved proofing result | Supplies required evidence | Records proofing reference/status where contracted |
| Recovery | Enforces policy and issues replacement credential | Holds multiple authenticators/recovery material | Verifies recovery authority, rotates holder key, revokes prior credential |
| Lifecycle | Enforces status policy | Presents current credential | Stores authoritative active/suspended/revoked/deleted state |
| Session revocation | Checks status on protected operations | Presents holder proof | Revokes sessions consistently across DII instances |
| OAuth/OIDC | Signs/verifies protocol tokens | Approves consent | Stores state, codes, issued-token and revocation records atomically |
| Audit/history | Emits privacy-minimised event | May retain portable receipts | Appends tamper-evident receipts and supports export/deletion |

The external authority must not receive DII signing private keys, passkey private material, passwords, MFA secrets or raw recovery secrets.

## 4. Lifecycle and recovery semantics

- **Register:** require a verified proofing result, at least one user-verifying authenticator public key and explicit consent. Allocate a tenant-scoped stable subject and credential ID atomically.
- **Authenticate:** issue a fresh challenge bound to tenant, credential ID, audience and operation. Verify holder signature and authenticator policy. Consume the challenge exactly once.
- **Add authenticator:** require a fresh proof from an existing authenticator and user confirmation. Store only the new public key and authenticator metadata.
- **Recover:** require an independent recovery authenticator or a fresh re-proofing result from the approved proofing authority. Atomically bind the replacement public key, revoke all previous credentials/sessions and append an audit receipt.
- **Suspend/revoke:** update authoritative status immediately. Every DII instance must observe the new status within the provider's declared bound; stale caches must not override revocation.
- **Delete:** revoke credentials and sessions first, then perform the contracted privacy deletion and retention process. Return an auditable deletion receipt and any legally required retention exceptions.
- **Export:** return the user's portable credential and privacy-minimised audit/verification receipts. Never export private keys or secrets.

Loss of every authenticator and recovery method requires re-proofing through an approved independent authority. DII must not invent a password-reset or secret-recovery fallback.

## 5. Session and protocol rules

- Sessions are short-lived, audience-bound and holder-bound. Protected operations require current credential status and fresh proof of possession.
- Logout revokes the session at the external authority; deleting a browser token alone is not represented as global revocation.
- OAuth/OIDC state, authorization codes, refresh-token rotation and token revocation require the external authority's atomic state operations. If those operations are unavailable, the corresponding protocol capability is not advertised.
- Rate limiting must be enforced by a qualified distributed edge/provider boundary; a process-local limiter is not sufficient for multi-instance production.
- DII signing-key rotation remains independent and is qualified against the configured managed signer.

## 6. Assurance and privacy

The credential's assurance level is derived from the actual proofing provider and authenticator policy, not from a caller-supplied claim. DII rejects proofing results with missing/non-positive timestamps or verification timestamps more than 30 seconds in the future; maximum proofing age remains an explicit policy decision for each assurance profile. DII must verify issuer, audience, tenant, time bounds, signature, holder binding, authenticator user-verification requirements and current status on every protected operation.

Audit receipts contain event type, tenant-scoped subject/credential references, policy version, timestamp, outcome and integrity proof. They must exclude raw tokens, proofing documents, passwords, MFA material and unnecessary personal data.

The user holds the portable credential. The customer/relying party remains responsible for downstream copies and records it controls. DII and the external authority must expose export and deletion outcomes without claiming to erase credentials already copied to user devices or relying parties.

## 7. Cryptographic audit-history verification

Audit-history verification does not trust provider-returned `verified`, `appendOnly` or `tenantBound` booleans. DII requires a detached Ed25519 signature from an explicitly configured DII trust anchor. This verifies the authority's signed statement about a tenant-bound receipt digest; it does **not** prove that the underlying log is append-only, complete, correctly ordered, or consistent with a previously observed checkpoint. The service therefore reports `signatureVerified: true` and `appendOnlyVerified: false`. Production qualification remains blocked until a verifiable append-only log protocol is implemented (for example, signed tree checkpoints, inclusion proofs, consistency proofs and a durable independent checkpoint/witness policy). The signed canonical payload is the UTF-8 JSON encoding of this ordered array:

`[1, keyId, tenantId, receiptId, digest, issuedAt]`

The authority returns a proof object containing `version`, `keyId`, `tenantId`, `receiptId`, `digest`, `issuedAt` and a base64url Ed25519 `signature`. DII verifies the signature against its configured public-key set and independently checks the tenant, receipt ID, digest format, key ID and timestamp (rejecting proofs dated more than 30 seconds in the future). Unsigned claims, unknown keys, tampering and cross-tenant proofs fail closed. This signature authenticates a receipt statement only; it is not an append-only log proof.

The runtime requires `IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON`, a JSON array of `{ "keyId": "...", "publicJwk": { "kty": "OKP", "crv": "Ed25519", "x": "..." } }` entries. Only public keys belong in this setting. Private signing keys must remain in the authority's protected signing environment. Key rotation must overlap old and new public keys until all receipts signed by the old key are outside the required verification-retention window. The authority is a DII state/audit service, not an external identity provider; DII owns the trust decision.

## 8. Credential-signing failure semantics

Initial issuance registers the holder-bound credential record before DII signs the portable credential. If DII signing fails after registration, the service attempts an idempotent compensating revocation using the recorded status version. If revocation is confirmed, issuance returns `PORTABLE_CREDENTIAL_ISSUANCE_FAILED`; if the authority cannot confirm revocation, issuance returns `PORTABLE_CREDENTIAL_ISSUANCE_ORPHANED`. In both cases no credential is returned to the caller.

Recovery atomically revokes the previous credential and its sessions while registering the replacement before DII signs the replacement token. If signing temporarily fails, the service returns `PORTABLE_RECOVERY_SIGNING_FAILED_RETRYABLE`. The caller must retry with the same idempotency key; the authority must return the same recovery result so DII can finish signing without repeating or forking the recovery transaction.

The authority must preserve idempotency results across retries and process restarts. These failure paths are covered by regression tests, but still require execution and live multi-instance conformance against the real authority.

## 9. Production gate

The new DII provider contract is `portable-identity-credential-authority-contract.mjs`. Its declared guarantees are assertions, not proof. Qualification must execute the real authority and prove:

1. credential issuance and holder-key binding;
2. signature, issuer, audience, tenant and expiry validation;
3. challenge single-use under concurrent replay;
4. authenticator loss, recovery and key rotation;
5. immediate revocation visibility across multiple DII instances;
6. session revocation and status-cache freshness;
7. OAuth/OIDC state and authorization-code single-use where enabled;
8. signed audit receipts, export and deletion;\n9. cryptographic append-only checkpoint/inclusion/consistency proofs and rollback detection;
9. provider outage and malformed-response fail-closed behavior;
10. fresh-process restart and cross-instance portability without DII persistence.

Until a real authority implements this contract and passes those tests, standalone first-party mode remains not qualified. Delegated standalone mode continues to rely on the customer's identity authority and its durable lifecycle/revocation semantics.


## Authenticator counter and challenge atomicity

The state authority's `consumeHolderChallenge` operation is responsible for enforcing authenticator credential binding and counter policy in the same durable transaction that consumes the one-time challenge.

- It must bind the assertion to the registered credential ID and public key.
- If both the previously stored and newly presented WebAuthn counters are non-zero, the new counter must be strictly greater; otherwise the assertion is rejected.
- A zero counter indicates an authenticator that does not expose a usable counter. It is not proof of monotonicity; the authority must still enforce signature verification, challenge single-use and credential binding.
- Counter state and challenge consumption must commit atomically. Failed comparisons must not consume the challenge or advance state.
- Successful authority responses must explicitly attest `authenticatorCredentialBound=true`, `authenticatorCounterAccepted=true`, and `authenticatorCounterMode=monotonic|zero-counter`. DII rejects responses without those attestations.

This contract is now enforced by the DII service and covered by regression tests. It does not mean a real authority has been qualified; its transaction, replay and concurrency behaviour still requires live multi-instance conformance.


## Audit Merkle inclusion proof protocol

DII now has a verifier for an RFC 6962-style Merkle inclusion proof. The portable authority may return an inclusion proof alongside the signed receipt statement:

- A checkpoint contains version, trusted key ID, tenant ID, tree size, SHA-256 root hash and issue time, signed by a DII-trusted Ed25519 audit key.
- A leaf binds version, tenant ID, receipt ID, monotonic sequence, event digest and creation time.
- The proof supplies the zero-based leaf index and bounded SHA-256 sibling path.
- DII verifies the checkpoint signature, key-ID/tenant/receipt/digest binding, leaf sequence/index relation and Merkle path to the signed root.

A valid inclusion proof establishes that one event is included in one signed checkpoint. It does **not** establish that a later checkpoint extends an earlier checkpoint, nor prevent an authority from presenting an older valid checkpoint. DII therefore continues to report append-only verification as false.

Production append-only qualification additionally requires a cryptographic consistency proof between successive tree checkpoints and a durable, independently protected witness of the highest accepted checkpoint per tenant. The witness must survive DII restarts and detect rollback/fork attempts. No process-local checkpoint cache may be treated as a production witness. The portable authority conformance gate separately requires inclusion proof and deliberately fails append-only integrity until consistency and witness qualification pass.


## 10. Independent checkpoint witness runtime configuration

The portable runtime composes the signed-checkpoint verifier with the HTTPS witness adapter; it does not treat the verifier's presence or a provider readiness declaration as proof of durability. Startup and runtime readiness require a separately operated witness endpoint whose health response attests all of: `status="ready"`, `atomicCompareAndSet=true`, `tenantIsolation=true` and `durable=true`.

Configure:

- `IDENTITY_PORTABLE_AUDIT_WITNESS_URL`: HTTPS base URL of the independently operated witness API. URL credentials, query strings and fragments are rejected.
- `IDENTITY_PORTABLE_AUDIT_WITNESS_TOKEN`: bearer credential injected from a secret manager; never commit it or place it in an image.
- `IDENTITY_PORTABLE_AUDIT_VERIFICATION_KEYS_JSON`: public Ed25519 trust anchors used to verify both signed audit receipt statements and signed Merkle checkpoints. Private keys remain outside DII runtime configuration.

The witness API must implement tenant-scoped `POST /v1/dii/audit-witness/health`, `read` and `advance` operations. `advance` must implement atomic compare-and-set against the previously witnessed tree size and root hash. DII verifies checkpoint signatures, tenant binding, monotonic tree growth and Merkle consistency before requesting advancement. Missing configuration, non-durable readiness, rollback, forks, failed consistency proofs or failed compare-and-set stop verification; no process-local witness fallback is permitted.

The runtime integration is covered by tests for successful signed bootstrap, missing witness configuration and non-durable/unready witness rejection. These tests establish composition and protocol behavior only; a real independently operated service must still pass live durability, isolation, concurrency and recovery qualification before production launch.
