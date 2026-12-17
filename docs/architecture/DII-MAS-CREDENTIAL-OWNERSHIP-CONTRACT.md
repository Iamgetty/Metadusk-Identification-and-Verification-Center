# DII ↔ MAS credential ownership contract

**Status:** DII-side contract definition; implementation and MAS runtime qualification pending. This document does not assert that a MAS endpoint, issuer, JWKS URL, or production credential provider is deployed.

## Ownership

- **DII** is authoritative for identity, organisation/tenant membership, application registration, approved redirect URIs, requested scopes, lifecycle status, and authorization decisions.
- **MAS** owns application and service-identity credentials, credential verifiers, authentication, credential issuance and rotation, authentication sessions, and service-token issuance/revocation.
- **MIS** may persist only explicitly approved non-secret DII metadata and protocol state. It is not a credential verifier, authenticator, token issuer, or secret store.
- **MCS** and external relying services validate MAS-issued tokens against an explicitly configured issuer, audience, and signing-key/JWKS contract.

No DII API, registry, metadata provider, database, or MIS adapter may store or verify a client/service secret, password hash, credential verifier, private key, or raw access/refresh token.

## DII authorization metadata

DII retains the following metadata and decisions:

- Application ID, owning identity/organisation, tenant binding, display name, public/confidential classification, exact redirect URI allowlist, approved scopes, status, creation/update timestamps, and a monotonically increasing authorization/configuration version.
- Service-identity ID, owning organisation, tenant binding, display name, approved scopes, status, creation/update timestamps, and authorization/configuration version.
- The decision whether the requesting identity may register, modify, suspend, or revoke an application or service identity.
- The decision whether a requested application/service scope is permitted by the organisation's current policy.

DII metadata must not contain a credential, credential hash/verifier, credential-derived secret, or a token. IDs are opaque references, not authentication credentials.

## MAS credential-provider boundary

The DII runtime must consume a separately configured, trusted MAS credential-provider module through an explicit versioned interface. The exact transport (in-process trusted module, authenticated service API, or another approved mechanism) is a deployment decision and must not be guessed in DII.

The logical provider operations are:

1. **Provision application credential** — MAS receives the DII-authorized application ID, tenant/organisation binding, application class, and approved configuration version. MAS creates the credential and returns the credential material once to the authorized caller. DII must not receive or persist a verifier.
2. **Provision service credential** — same model for a DII-authorized service-identity ID and scope/configuration version.
3. **Authenticate credential** — MAS validates the presented credential and returns a bounded authentication result; DII then independently resolves current metadata and performs its authorization decision.
4. **Rotate credential** — MAS rotates the credential for the referenced application/service identity and returns new credential material once. DII first checks caller authority and current entity status, then coordinates the MAS operation.
5. **Revoke credential** — MAS revokes credential validity. DII changes metadata status/version and ensures authorization/token invalidation semantics are explicit; an unavailable MAS revocation operation must fail closed.
6. **Issue service token** — MAS issues a short-lived token only after DII has supplied or attested the current application/service identity, tenant, approved scopes, and authorization/configuration version. The token must be bound to an agreed issuer, audience, subject, and scope contract.

These are logical operations, not names or URLs for an existing deployed API. The MAS team must publish a versioned schema, error model, authentication mechanism, issuer/JWKS contract, idempotency rules, timeout/retry rules, and revocation/rotation semantics before a concrete adapter is implemented.

## Required invariants

- DII checks the caller's authority before asking MAS to provision, rotate, or revoke credentials.
- MAS never widens scopes or tenant/organisation binding beyond the values authorized by DII.
- A changed or revoked DII metadata version invalidates previously issued service authorization according to a tested, bounded revocation SLA. A stale authorization version must be rejected.
- Secret material is returned at most once to the authorized provisioning/rotation caller, is never logged, and is never included in DII metadata, audit payloads, traces, errors, or MIS requests.
- DII does not authenticate application/service credentials locally, including by hashing them in an in-memory or database registry.
- MAS outage, invalid issuer/audience, stale authorization version, missing provider, and ambiguous rotation outcomes fail closed. No fallback to process memory, PostgreSQL, MIS, static bearer values, or a second credential authority is allowed.
- Provisioning and rotation require idempotency/correlation identifiers so retries cannot silently create multiple live credentials.
- Revocation must be tested across MAS token issuance, DII authorization, and relying-party validation; deleting a DII metadata row alone is not a substitute for credential/token revocation.
- DII's authorization decision remains independent of authentication: successful MAS authentication does not grant an application or service identity any scope that DII has not approved.

## DII API consequences

The existing DII application and service-identity endpoints must be migrated as a coordinated API change:

- Create/register endpoints create DII metadata and invoke MAS provisioning only after DII authorization. Their response may return one-time MAS credential material, but that material must not be persisted or re-readable through list/find APIs.
- List/find/update-scope endpoints return metadata only.
- Rotate endpoints become orchestration calls to MAS after DII authorization; they must not call local registry methods that hash or replace a secret.
- Delete/suspend endpoints coordinate DII status/version changes with MAS credential/token revocation and fail closed when required revocation guarantees cannot be met.
- Token issuance and OAuth client authentication must use MAS authentication/issuance, then ask DII for current authorization. DII's current local OAuth implementation must not be considered MAS-backed merely because its metadata is in MIS.
- Existing in-memory registries that generate secrets are development-only legacy implementations and must not be wired into a production MAS-owned credential path.

Until this migration is complete, the affected production capability must remain disabled or explicitly unqualified. The MIS adapter's current fail-closed overrides are necessary but insufficient: the generic metadata contract still declares `authenticate` and `rotate`, and the current DII HTTP routes still call local registry rotation methods.

## Acceptance tests before production qualification

1. Inspect all DII source, route, OAuth, background-job, logging, telemetry, and test paths for secret generation, hashing, comparison, persistence, or output.
2. Prove that DII metadata schemas and all MIS/customer metadata requests reject credential/secret fields recursively.
3. Prove application and service-identity provisioning/rotation are delegated to MAS and that DII cannot retrieve secret material after the one-time response.
4. Prove MAS authentication success alone does not bypass DII tenant, status, organisation membership, scope, or configuration-version authorization.
5. Prove revoked/suspended identities and changed scopes/configuration versions cannot obtain new service tokens, and old tokens are rejected within the agreed revocation SLA.
6. Exercise MAS unavailable, timeout, retry, duplicate request, partial rotation, stale version, invalid issuer/audience, and replay cases; all ambiguous security outcomes fail closed.
7. Verify logs, traces, metrics, audit records, exceptions, snapshots, and test fixtures contain no real credential material.
8. Run the complete six-profile DII storage/authority conformance suite. The credential boundary is orthogonal to the three customer-selected storage modes and does not create a fourth state authority.

## Current known gap

At the reviewed DII revision, `InMemoryApplicationRegistry` and `InMemoryServiceIdentityRegistry` generate and hash secrets locally; `http-server.mjs` exposes local secret rotation routes; `customer-metadata-store.mjs` still requires `authenticate` and `rotate` methods; and the native OAuth server consumes the local application/service registries. The MIS adapter overrides four credential methods to fail closed, but no MAS credential-provider adapter is wired. This is a real implementation gap, not a claim that MAS is already integrated.

## Scope guard

This work is DII-side only. It does not implement MIS, create/provision a DII-owned database, change customer-owned database qualification, alter MTS, or deploy infrastructure. TradeMate remains a post-launch DII integration.
