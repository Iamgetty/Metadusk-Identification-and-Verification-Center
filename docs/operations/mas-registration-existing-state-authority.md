> **SUPERSEDED — NOT AN APPROVED IMPLEMENTATION PATH (owner decision 2026-12-16).** This runbook describes the rejected external State Authority/Durable Object design. Do not follow its deployment, registration, witness, or configuration steps. Retained for historical reference only. Follow [the current DII architecture decision](../../apps/identity-core/deploy/DII-STANDALONE-PORTABLE-CREDENTIAL-ARCHITECTURE.md).

---

# MAS registration on the existing DII State Authority

Status: implemented in the DII PR branch; not deployed or production-qualified. This document describes the implemented code and remaining operator gates.

## Existing authority discovered

The DII branch already contains:
- `apps/identity-core/cloudflare/dii-state-authority-worker.mjs`
- `apps/identity-core/wrangler.dii-state-authority.toml`
- the `DiiTenantState` Durable Object, with SQLite-backed tenant state, transactional writes, state expiry, and idempotency records.
- a dedicated `metadusk-dii-state-authority` Worker configuration, separate from the shared public Identity Worker and MTS routing.
- a separate DII signing Worker and its existing signer service binding.

This is the preferred existing durable authority boundary for the MAS registration protocol. Do not add another database, Durable Object class, Worker, queue, cache, or replay service for this feature. Do not attach the new operation to the shared public Identity Worker or the MTS Worker.

## Implemented extension to the existing authority

The branch adds two narrowly scoped operations to the existing Worker and the existing `DiiTenantState` class:

### `registerMasIdentity`

Input:
- `tenantId`
- `clientId`
- `registrationRequestRef`
- `principalType` (the values allowed by the existing DII MAS contract)
- normalized `identity` object from `DiiMasRegistrationService`

Behavior:
1. Validate all fields against the shared DII MAS registration contract. Reject unknown fields and invalid Unicode/control characters.
2. Construct the unique registration key from the exact tuple `[tenantId, clientId, registrationRequestRef]`.
3. Construct a canonical request digest from the tuple, principal type, and normalized identity.
4. Within `ctx.storage.transactionSync`, atomically:
   - read the existing registration for that tuple;
   - return `conflict` if the existing request digest differs;
   - return `already_processed` with the same principal/subject references if it matches;
   - otherwise allocate stable DII principal and subject references, store the registration and return `created`.
5. Never accept or persist password hashes, passkeys, MFA seeds, credential verifiers, authentication sessions, or MAS tokens. Those remain MAS-owned.
6. Use the existing tenant state store and audit facilities. The operation must not bypass the existing audit policy or mark itself production-ready when the signer/witness is degraded.

The Node-side repository adapter maps the Worker response to the exact repository result consumed by `DiiMasRegistrationService.safeRepositoryResult`.

### `consumeMasServiceNonce`

Input:
- `tenantId`
- `scope` (must equal `dii.mas.registration`)
- `keyId`
- `nonce`
- `expiresAt`
- `correlationId`

Behavior:
1. Validate the bounded fields and require an expiry strictly after current time and no later than the signature policy's maximum lifetime.
2. Within `ctx.storage.transactionSync`, use a unique key over `[scope, keyId, nonce]`.
3. If the key already exists, return `consumed: false`.
4. Otherwise write it into the existing `state_records` table with `expires_at` and return `consumed: true`.
5. The operation must remain atomic under concurrent requests and across Worker instances/restarts through the existing Durable Object storage.
6. Do not add a new table, Durable Object class, or separate nonce service. Existing expiry cleanup may remove expired nonce rows.

## Node-side provider adapter

The branch implements `dii-mas-state-authority-repository.mjs` and the built-in runtime composition. They call the existing DII State Authority Worker over HTTPS using its existing service-auth contract. The adapter:
- use a fixed configured HTTPS origin and fixed operation paths; no caller-controlled URL/path;
- send tenant-scoped requests with bounded JSON and strict response-size limits;
- reject non-2xx responses, malformed envelopes, mismatched tenant/scope and unexpected result fields;
- expose `registrationService.registerOrRecover` and `registrationService.consumeServiceNonce`;
- expose a readiness check that verifies state-authority health and DII signer health;
- never place the Worker service token in source, vars, logs, or public frontend configuration.

This adapter does not replace the direct mTLS listener. The MAS-to-DII transport remains direct private HTTPS with client-certificate validation and RFC 9421 signatures. The Worker service token is an internal DII-to-DII authority credential, not a substitute for MAS mTLS or message signatures.

## Required qualification before using this provider

- Two concurrent identical registration requests produce one created and one already-processed result with identical subject/principal references.
- Reuse of a registration tuple with changed identity or principal type returns conflict.
- A retry after Worker restart returns the original references.
- Two concurrent uses of the same nonce produce exactly one successful consumption.
- Reuse of a consumed nonce after Worker restart is rejected.
- Expired and overlong-lifetime nonces are rejected.
- Cross-tenant state access is rejected.
- The worker does not accept credential verifier fields or unexpected properties.
- Signer/witness degradation makes registration readiness fail closed.
- Existing portable credential, audit, OIDC, token-revocation and MTS isolation tests continue to pass.

## Deployment and cost constraints

The existing DII State Authority Worker is a separately named resource in its own Wrangler configuration. Before any deployment, verify the actual Cloudflare account, Worker name, Durable Object binding, migration history, secrets and Free-plan quotas. Do not deploy or migrate the shared Identity Worker. Do not create AWS or paid infrastructure for this extension. If the existing Worker/DO quotas or data-retention requirements cannot support production safely at $0, stop and obtain an explicit cost decision rather than silently introducing paid services or weakening durability.

## Current verified boundary

The branch now contains `registerMasIdentity` and `consumeMasServiceNonce` in the existing Worker operation allowlist and `DiiTenantState` switch, the fixed-origin Node repository adapter, and the built-in runtime provider. The Worker route uses the same `/v1/dii/portable-identity/<operation>` path, bearer-token header, and `{ ok: true, result }` envelope expected by the adapter. Automated tests cover adapter mapping, response validation, runtime composition, and the Worker source contract. The latest code still requires exact-head CI to pass. The deployed Worker, its secret configuration, production listeners, and MAS-to-DII live network path have not been changed or verified.


## Runtime composition and configuration

The DII runtime can select the built-in composition with
`IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE=builtin:dii-state-authority`.
It requires the following deployment-supplied values:

- `IDENTITY_MAS_STATE_AUTHORITY_URL`: HTTPS origin of the existing DII State Authority Worker (origin only; no path, query, or fragment).
- `IDENTITY_MAS_STATE_AUTHORITY_TOKEN`: the existing Worker service-auth token, provisioned through the deployment secret manager and kept separate from MAS mTLS credentials.
- `IDENTITY_MAS_REGISTRATION_TRUST_MODULE`: absolute path to a root/runtime-owned operator module exporting `createDiiMasRegistrationTrustProvider({env})`.

The trust provider must supply the dedicated listener's TLS `key`, `cert`, and client `ca`; `expectedAuthority`; `resolvePeerCertificate`; `resolveMasPublicKey`; `diiSigningKeyProvider`; and a `healthCheck()` that returns exactly `true` only when every trust dependency is qualified. It may optionally expose `close()`. The built-in composition never creates certificates, key material, or placeholder trust.

Startup and readiness remain fail-closed. The state-authority Worker currently reports `degraded` because signer/witness, backup/restore, portable-authority conformance, and independent security assessment are not qualified. Consequently, the composed provider's health check returns false and the MAS listener must not be exposed as ready until those blockers are resolved.
