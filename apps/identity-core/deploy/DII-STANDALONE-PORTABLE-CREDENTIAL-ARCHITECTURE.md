# DII identity architecture and storage profiles

**Status: NOT PRODUCTION QUALIFIED**  
**Architecture decision: 2026-12-18**  
**Supersedes:** the 2026-12-16 decision that excluded a fourth state-authority profile.

## 1. Approved architecture boundary

DII supports four explicit storage/state arrangements:

1. **Standalone:** no customer-owned database, no MIS, and no DII State Authority dependency.
2. **Customer-owned database:** the customer owns and controls the selected database.
3. **Metadusk Identity Storage (MIS):** the customer explicitly selects the separately operated Metadusk Identity Storage service.
4. **DII State Authority:** a separately operated, Metadusk-controlled service that provides authoritative, durable identity state to DII through an explicit, versioned service contract.

The fourth arrangement is reinstated as an official architecture option. It is not a hidden fallback: a deployment must declare which arrangement it uses, and must fail closed if that selected provider is unavailable. The State Authority is not silently imposed on standalone, customer-database, or MIS deployments.

Storage/state arrangement remains independent of identity-authority selection. Each of the four arrangements must be qualified with both first-party and delegated identity authority, producing eight launch profiles.

## 2. DII State Authority responsibilities

DII State Authority is the authoritative persistence boundary for deployments that explicitly select profile 4. Its intended responsibility is to provide durable, consistency-controlled identity state needed by DII workflows, including:

- identity registration and lifecycle state;
- credential status, revocation and key-rotation state;
- session validity, expiry and revocation;
- atomic consumption of single-use challenges and authorization artifacts;
- OAuth/OIDC replay-prevention state where those flows are enabled;
- durable audit receipts and integrity/history records;
- privacy export and deletion workflow state.

These are architectural responsibilities, not a claim that every operation is already implemented or production-qualified. The service contract must define tenant scoping, authorization, consistency/atomicity, idempotency, retention, deletion, auditability, availability, backup/recovery, key management and versioning. DII must not invent endpoints, token issuers, JWKS locations or machine-identity contracts; only explicitly approved and implemented contracts may be used.

The deployed `metadusk-identity` Worker was previously observed with a `DII_STATE_AUTHORITY` service binding to `metadusk-dii-state-authority`, which uses a Durable Object SQLite namespace. That binding is consistent with reinstating this fourth profile, but its presence alone does not prove that the integration is healthy, secure, complete or production-qualified. Verify the live binding, callers, service contract and runtime behavior before relying on it.

## 3. Storage isolation rules

Each deployment must use only its declared arrangement:

- **Standalone:** must not use a DII-owned durable database, Cloudflare Durable Objects/SQLite, KV, R2, a hidden DII-managed persistence layer, a customer database, MIS or DII State Authority.
- **Customer-owned database:** uses only the customer's selected database and approved adapter.
- **MIS:** uses only the approved, versioned MIS API and MIS tenant-isolated storage.
- **DII State Authority:** uses only the approved DII State Authority service contract and its dedicated, tenant-isolated persistence. It must not fall back to MIS, a customer database, process memory or another provider.

The managed signing service may sign credentials and tokens, but signing alone does not make it a state authority. DII State Authority owns durable state only for deployments that explicitly select profile 4.

## 4. Required identity capabilities

The agreed identity capability contract applies across all profiles:

- identity registration and proofing-result binding;
- holder authentication, MFA enrollment/challenge and recovery;
- identity lifecycle and key rotation;
- session validation, expiry and revocation;
- OAuth/OIDC state, consent and authorization-code replay prevention where enabled;
- tenant isolation and abuse controls;
- audit receipt creation, history and integrity;
- privacy export and deletion;
- signing and signing-key rotation.

A profile may claim a capability only when its selected architecture can actually provide the required semantics. Global immediate revocation, atomic single-use challenge/code consumption, recoverable key rotation, durable audit history and deletion/export across instances require suitable state and consistency guarantees. Signed tokens or short expiry alone do not prove those guarantees.

Where a selected provider cannot provide a required guarantee, the implementation must fail closed and that profile remains unqualified. Do not silently weaken the capability contract.

## 5. Conformance and launch gate

The same 18 required identity checks apply to all eight storage/authority combinations:

- standalone + first-party;
- standalone + delegated;
- customer-owned database + first-party;
- customer-owned database + delegated;
- MIS + first-party;
- MIS + delegated;
- DII State Authority + first-party;
- DII State Authority + delegated.

Each profile must execute real provider/runtime tests. Synthetic runner coverage, mock responses, provider self-attestation or successful typechecks are not production qualification. Evidence must be bound to the exact tested commit and runtime, authenticated, and reviewed against security, privacy, backup/recovery and operational controls.

The State Authority profile must additionally prove cross-instance consistency, atomic single-use operations, tenant isolation, revocation propagation, audit integrity, deletion/export behavior, failure handling and recovery against the actual deployed service. A Worker binding or Durable Object namespace by itself is not qualification evidence.

## 6. Integration and migration boundaries

- The State Authority profile is an explicit fourth option, not a universal dependency for all DII deployments.
- Existing callers of `DII_STATE_AUTHORITY` must be inventoried and mapped to the approved contract before the binding or backing namespace is changed.
- Do not remove or disable the deployed `metadusk-dii-state-authority` Worker or its Durable Object namespace as part of documentation or PR cleanup.
- Customer-owned database mode uses only the customer's selected database.
- MIS mode uses the approved versioned MIS API and its own tenant-isolated storage. Do not invent a speculative MIS endpoint.
- DII owns identity authority, identity lifecycle and authorization. Authentication mechanisms, authenticators, authentication sessions and token services follow the approved MAS boundary.
- No MIS or State Authority service-token issuer, JWKS endpoint or machine-identity API may be invented. Use only an approved, implemented contract.
- No production binding, route, database, namespace or deployment is changed by this architecture decision alone. Runtime migration requires separate validation and a controlled change plan.
