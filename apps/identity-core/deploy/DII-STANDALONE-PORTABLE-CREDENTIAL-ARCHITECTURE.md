# DII standalone identity architecture — current decision

**Status: NOT PRODUCTION QUALIFIED**  
**Owner clarification: 2026-12-16**  
**Supersedes:** the portable-credential design that required an external durable state authority.

## 1. Approved boundary

DII has exactly three customer-selected storage choices:

1. **Standalone:** no customer-owned database and no MIS.
2. **Customer-owned database:** the customer owns and controls the selected database.
3. **MIS:** the customer explicitly selects the separately operated Metadusk Identity Storage service.

Storage selection is independent of identity-authority selection. Each storage choice must be qualified with both first-party and delegated identity authority, producing six launch profiles.

There is no fourth mandatory external state authority.

Standalone must not use:
- a DII-owned durable database;
- Cloudflare Durable Objects/SQLite, KV, R2 or another DII-managed persistence layer;
- a hidden DII-operated cache, queue, object store or process-local durable substitute;
- a customer database or MIS;
- another mandatory external state-authority service.

The managed signing service may sign credentials and tokens, but it is not a state authority and must not become one.

## 2. Rejected historical proposal

An earlier proposal used holder-bound portable credentials plus an external state-authority API for credential status, atomic challenge consumption, recovery, revocation, OAuth/OIDC state and audit history. That proposal is **not approved** because it introduced a fourth authority into the standalone mode.

The following existing artefacts implement or describe that superseded proposal and must not be used to qualify standalone:

- `apps/identity-core/adapters/portable-identity-runtime.mjs`;
- `apps/identity-core/src/portable-identity-credential-authority-contract.mjs`;
- `apps/identity-core/src/portable-identity-credential-service.mjs`;
- `apps/identity-core/src/portable-credential-oidc-state-store.mjs`;
- `apps/identity-core/scripts/run-portable-identity-authority-conformance.mjs`;
- the deployed `metadusk-dii-state-authority` Worker and its Durable Object SQLite namespace.

The process-backed launch conformance registry must not invoke the superseded portable-authority runner. Its reports must not count toward standalone first-party evidence. The deployed state-authority Worker must remain disconnected from the standalone identity runtime; its existence is not proof of an approved architecture.

## 3. Required standalone capability semantics

Standalone remains a first-class product choice and must meet the agreed capability contract. A holder-controlled credential and authenticator may be part of a future stateless design, but they are not sufficient evidence by themselves.

The design must prove, without a fourth authority or hidden persistent store:

- identity registration and proofing-result binding;
- holder authentication, MFA enrollment/challenge and recovery;
- identity lifecycle and key rotation;
- session validation, expiry and revocation;
- OAuth/OIDC state, consent and authorization-code replay prevention where enabled;
- tenant isolation and abuse controls;
- audit receipt creation, history and integrity;
- privacy export and deletion;
- signing and signing-key rotation.

Several of these guarantees normally depend on durable state. In particular, global immediate revocation, atomic single-use challenge/code consumption, recoverable key rotation, durable audit history and deletion/export across instances cannot be claimed merely from a self-contained signed token or short expiry.

No alternative protocol is approved yet. The engineering task is to define complete semantics and demonstrate them with real multi-instance tests. Where a guarantee is not provided, the implementation must fail closed and the mode remains unqualified. Do not silently weaken the capability contract.

If no design can meet both the full capability requirement and the no-state boundary, record the contradiction for an explicit owner decision. Do not solve it by adding a fourth authority or by relabelling DII-managed persistence.

## 4. Conformance and launch gate

The same 18 required identity checks apply to all six storage/authority combinations:

- standalone + first-party;
- standalone + delegated;
- customer-owned database + first-party;
- customer-owned database + delegated;
- MIS + first-party;
- MIS + delegated.

Each cell must execute real provider/runtime tests. Synthetic runner coverage, a mock response, a provider's self-declared guarantee or a successful typecheck is not production qualification. Evidence must be bound to the exact tested commit and runtime, authenticated, and reviewed against the relevant security, privacy, backup/recovery and operational controls.

The launch gate must reject evidence from the superseded external-authority runner. Until a replacement standalone design exists and passes all required checks, standalone first-party remains blocked from production qualification.

## 5. Related integration boundaries

- Customer-owned database mode uses only the customer's selected database and approved adapter.
- MIS mode uses the versioned MIS API and its own tenant-isolated storage. The DII-side metadata adapter is not the complete MIS storage integration.
- DII owns identity authority, identity lifecycle and authorization. Authentication mechanisms, authenticators, authentication sessions and token services follow the approved MAS boundary. No MIS service-token issuer or JWKS endpoint may be invented; use only the approved versioned machine-identity contract.
- DII must not silently fall back to memory, another database or a different authority when a selected provider is unavailable.
