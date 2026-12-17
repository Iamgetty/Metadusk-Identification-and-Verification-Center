# DII ↔ MIS plug-in socket

**Status:** DII-side metadata adapter implemented against the current MIS provider route; concrete MIS operation handlers, issuer wiring and live conformance remain pending. This socket does not make MIS a dependency for standalone or customer-owned-database deployments.

## Plug-in point

DII loads trusted customer metadata providers through `IDENTITY_CUSTOMER_METADATA_STORE_MODULE`. The MIS adapter implements that factory contract:

```js
export function createCustomerMetadataStore({ tenantId, env, fetchImpl })
```

The adapter reuses DII's versioned remote metadata transport but translates its generic `/v1/metadata/{group}/{method}` requests to the MIS contract's `/v1/dii/metadata/{group}/{method}` route. The existing customer-provider transport is not changed. The transport's `maintenance.cleanupExpired` operation is mapped to MIS `system.cleanupExpired`. Readiness remains `GET /health/ready`.

## Configuration supplied at activation

- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE`: absolute path to the packaged MIS adapter.
- `IDENTITY_CUSTOMER_TENANT_ID`: tenant assigned by the authenticated MIS onboarding/control plane.
- `IDENTITY_MIS_API_URL`: HTTPS origin for the MIS API.
- `IDENTITY_MIS_API_TOKEN`: short-lived, tenant-bound MAS-issued service token injected by the approved runtime secret manager; never exported or committed. This environment-variable form is a qualification/test bootstrap only. Production requires a MAS token-provider integration that refreshes and rotates tokens without a long-lived static bearer value.

MAS owns authentication mechanisms, authenticators, authentication sessions and token services. DII owns identity authority, identity records/lifecycle, proofing and authorization, and supplies the approved application-to-tenant/scope binding to MAS through a versioned hand-off. The MIS provider verifies the MAS-issued service token using its separately configured issuer/JWKS/audience contract. The issuer, audience, subject-to-tenant binding, scopes, refresh, revocation and token lifecycle must be approved and qualified before activation. Do not substitute a static shared secret or invent an issuer URL.

The adapter uses metadata contract `1.1.0` and OAuth/OIDC state contract `1.2.0`, including tenant context on every operation, authenticated HTTPS, redirect rejection, bounded timeouts/responses and tenant-bound readiness.

## Ownership boundary

MIS stores only approved tenant-scoped non-secret metadata and protocol state. It rejects password hashes, client/service credential verifiers, MFA/recovery secrets, private keys and raw access/refresh tokens before transmission. The four application/service-identity verifier operations (`applications.authenticate`, `applications.rotate`, `serviceIdentities.authenticate`, `serviceIdentities.rotate`) fail closed in this adapter with `MIS_SECRET_PROVIDER_REQUIRED`; they are not sent to MIS. They require a separately approved credential-secret provider and must not be silently redirected to memory or another database.

## Activation gate

The adapter is not auto-selected. MIS remains unavailable for production selection until its operation handlers and schemas are implemented, the service-principal issuer and tenant authorization model are approved, and live conformance passes tenant isolation, atomic one-time operations, revocation consistency, expiry, idempotency, outage/fail-closed, backup/restore, deletion, audit and load tests. DII must never silently fall back to memory or another database when MIS is selected.

The tests in `test/mis-customer-metadata-store.test.mjs` use synthetic responses only. They prove the DII-side route mapping, secret boundary and failure behavior, not that a live MIS service exists or conforms.

## Scope of this socket

This implementation connects the MIS metadata and OAuth/OIDC protocol-state provider boundary only. It does not claim that MIS already implements DII identity-account storage, credential-secret storage, account-security/rate-limiting, verification evidence, lifecycle/audit APIs or signing-key services. Those require explicit versioned contracts and concrete provider implementations. Signing private keys and password/client/service credential verifiers remain outside the MIS metadata API.

Therefore this PR prepares the DII-side metadata socket and blocks unqualified full `IDENTITY_PERSISTENCE_PROVIDER=metadusk-mis` selection. It is not permission to label the complete MIS storage mode production-ready. The complete DII storage adapter must be qualified as one full storage mode before MIS can be offered for production selection.
