# DII ↔ MIS plug-in socket

**Status:** implemented integration boundary; MIS service integration and production qualification remain pending. This socket does not enable MIS mode or create a dependency for standalone or customer-owned-database deployments.

## Plug-in point

DII already loads trusted customer metadata providers through `IDENTITY_CUSTOMER_METADATA_STORE_MODULE`. The MIS adapter implements that exact factory contract:

```js
export async function createCustomerMetadataStore({ tenantId, env, fetchImpl })
```

When MIS is released, the DII installation can point that existing setting at the installed adapter file (an absolute, root/runtime-owned path). No DII API routes or identity business logic need to change.

## Configuration supplied at activation

- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE`: absolute path to the packaged MIS adapter.
- `IDENTITY_CUSTOMER_TENANT_ID`: tenant assigned by the authenticated MIS onboarding/control plane.
- `IDENTITY_MIS_API_URL`: HTTPS origin for the MIS API.
- `IDENTITY_MIS_API_TOKEN`: short-lived/scoped service credential injected by the deployment secret manager; never exported or committed.

The adapter maps MIS endpoint/token into DII's existing remote metadata transport. It uses the current metadata contract `1.1.0` and OAuth/OIDC state contract `1.2.0`, including tenant context on every operation, authenticated HTTPS, redirect rejection, bounded timeouts/responses, and tenant-bound readiness.

## Ownership boundary

MIS stores the metadata and protocol state assigned to its persistence contract. DII retains identity policy and authentication authority unless a separate, explicitly qualified identity-provider integration is selected. The metadata socket rejects password hashes, client/service secret verifiers, MFA/recovery secrets, private keys and raw access/refresh tokens before transmission. A future secret-verifier provider is a separate contract; it must not be smuggled into MIS metadata.

## Activation gate

The adapter is deliberately not auto-selected. MIS remains unavailable for production selection until its API version and schema are published, the service identity and tenant authorization model are implemented, and live conformance passes tenant isolation, atomic one-time operations, revocation consistency, expiry, idempotency, outage/fail-closed, backup/restore, deletion, audit and load tests. DII must never silently fall back to memory or another database when MIS is selected.

The tests in `test/mis-customer-metadata-store.test.mjs` use synthetic responses only. They prove the DII-side socket contract and safety checks, not that a live MIS service exists or conforms.

## Scope of this socket

This implementation plugs the MIS metadata and OAuth/OIDC protocol-state provider boundary only. It does not claim that MIS already implements DII identity-account storage, authentication, session management, credential-secret storage, account-security/rate-limiting or signing-key services. Those are distinct DII provider contracts and must be connected only if the approved MIS ownership model assigns them to MIS. In particular, signing private keys and password/client/service credential verifiers remain outside the metadata API.

Therefore this PR prepares the metadata socket and prevents an unqualified full `IDENTITY_PERSISTENCE_PROVIDER=metadusk-mis` selection from starting. It is not permission to label the complete MIS storage mode production-ready. When MIS is launched, its published API must be mapped to this socket and any additional provider contracts it is responsible for, then qualified as one complete storage mode.
