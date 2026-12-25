# DII customer-hosted metadata HTTP protocol

The built-in HTTP metadata adapter at `/app/adapters/http-customer-metadata-store.mjs` lets DII call a customer's own durable metadata/OAuth service without requiring a DII database or a customer-written Node.js module.

The customer service remains the system of record. It must implement the metadata-store contract versions **1.1.0** and **1.2.0**, enforce tenant isolation, and provide the transactionality and consistency guarantees described below. The adapter is transport only; it does not add local caching, retries, queues, or persistence.

## Runtime configuration

Set these protected environment variables:

- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE=/app/adapters/http-customer-metadata-store.mjs`
- `IDENTITY_CUSTOMER_METADATA_API_URL=https://metadata.customer.example` — HTTPS origin only; no path, query, fragment or embedded credentials.
- `IDENTITY_CUSTOMER_METADATA_API_TOKEN` — bearer token of at least 32 characters, supplied through the runtime secret manager.
- `IDENTITY_CUSTOMER_TENANT_ID` — the same tenant identifier used by the identity provider.

Never put the token in Git, an image, a URL, a command-line argument or logs.

## Request contract

Every operation is an HTTPS POST:

`POST /v1/dii/metadata/{group}/{method}`

Headers:

- `Authorization: Bearer <customer-api-token>`
- `Content-Type: application/json`
- `Accept: application/json`
- `Cache-Control: no-store`

Body:

```json
{
  "tenantId": "tenant-a",
  "args": ["operation-argument-1", {"example": true}]
}
```

The `args` array contains the operation's positional arguments in their original order. The adapter appends the trusted tenant context inside DII and removes it before transmission. The remote service must derive the authorized tenant from the authenticated API credential and verify that it matches the supplied `tenantId`; never trust the body tenant alone.

Successful responses use:

```json
{ "ok": true, "tenantId": "tenant-a", "result": null }
```

Replace `null` with the operation result. Both `ok: true` and the exact response `tenantId` are mandatory; the adapter rejects missing or mismatched tenant identifiers. The adapter also rejects non-2xx responses, redirects, non-JSON responses, malformed envelopes, oversized responses and transport failures. It exposes only a generic provider-unavailable error to DII callers.

## Required operation routes

| Group | Methods |
| --- | --- |
| `applications` | `create`, `list`, `find`, `authenticate`, `rotate`, `revoke` |
| `organisations` | `create`, `find`, `listForIdentity`, `membership`, `members`, `addMember`, `updateRole`, `removeMember` |
| `serviceIdentities` | `create`, `find`, `authenticate`, `rotate`, `revoke` |
| `federation` | `create`, `list`, `find`, `findByAudience`, `revoke` |
| `oauthState` | `getConsent`, `saveConsent`, `createPending`, `consumePending`, `createAuthorizationCode`, `redeemAuthorizationCode`, `recordIssuedToken`, `isTokenRevoked`, `revokeToken`, `revokeConsent` |

The adapter also exposes the optional contract capabilities when the remote service implements them:

- Applications: `updateScopes`.
- Service identities: `list`, `updateScopes`.
- OAuth state: `getAuthorizationCodeChallenge`, `createRefreshToken`, `rotateRefreshToken`, `revokeRefreshToken`, `listConsents`, `saveOidcLoginState`, `consumeOidcLoginState`, `saveOidcSession`, `getOidcSession`, `deleteOidcSession`, `saveOidcIdentity`, `getOidcIdentity`.
- Maintenance: `POST /v1/dii/metadata/system/cleanupExpired` with an empty `args` array.

### OIDC state and session argument contract

The optional OIDC methods are required when `IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc` is selected:

- `saveOidcLoginState(stateHash, record, expiresAt)`: persist the hashed, single-use login state and its record; `expiresAt` is Unix time in seconds.
- `consumeOidcLoginState(stateHash)`: atomically return and consume the state, or return `null` when missing, expired or already consumed.
- `saveOidcSession(sessionHash, record, expiresAt)`: persist the hashed session and its record; `expiresAt` is Unix time in seconds. The record includes `expiresAt` as Unix time in milliseconds. Preserve that field exactly.
- `getOidcSession(sessionHash)`: return the stored record, including its `expiresAt` field, or `null` when expired or absent.
- `deleteOidcSession(sessionHash)`: delete the session and return a boolean.
- `saveOidcIdentity(subject, record)` and `getOidcIdentity(subject)`: persist and retrieve the tenant-scoped identity snapshot.

The remote service must enforce expiry when reading sessions, not only during cleanup. DII independently checks the returned session expiry before contacting the identity provider. State consumption must be atomic across all customer-service replicas.

For `oauthState/isTokenRevoked`, `result` must be a JSON boolean.

## Readiness

The adapter calls `POST /v1/dii/metadata/system/health` with the same bearer authentication, tenant-bound request envelope and `Cache-Control: no-store` header. Return the standard success envelope with `result: { "status": "ready" }`. Readiness is true only when the service is available, its durable store is healthy, the response includes the exact configured `tenantId`, and the result status is `ready`. Missing or mismatched tenant identity fails readiness.

## Required customer-side guarantees

The remote service must provide all of the following before production qualification:

1. Bind each API credential to exactly one tenant; enforce that binding on every operation.
2. Persist all registry, consent, authorization-code, refresh-token, OIDC state/session and revocation data durably.
3. Make `consumePending`, `redeemAuthorizationCode`, refresh-token rotation and all single-use operations atomic under concurrency. A state/code/token can succeed at most once across all replicas.
4. Enforce expiry on reads and redemption, not only through cleanup.
5. Make revocation authoritative and immediately visible to every service replica.
6. Make organisation membership and role changes tenant-scoped and transactionally consistent.
7. Return no credentials, private keys or unrelated tenant records.
8. Support restart and multi-instance operation without loss of protocol state.
9. Provide an authenticated readiness endpoint that fails when the durable store is unavailable.
10. Keep audit, backup, retention, deletion and data-subject obligations under the customer's control.

The DII conformance command must be run against the actual customer service. A successful transport test or a healthy endpoint alone does not establish these guarantees.

## Example route handler

The customer may implement these routes in any language or framework. Each handler should authenticate the bearer token, resolve its tenant binding, compare it with the request tenant, validate the positional arguments, execute the operation transactionally, and return the result envelope. The API token is an integration credential, not an end-user identity token.

## Run delegated provider conformance

The repository conformance runner supports this built-in transport directly. Run it only against an isolated customer staging tenant with dedicated synthetic fixtures:

```sh
NODE_ENV=staging \
IDENTITY_ALLOW_CONFORMANCE_WRITES=true \
IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:remote-http \
IDENTITY_CUSTOMER_TENANT_ID=mdi-conformance-example \
IDENTITY_CUSTOMER_METADATA_API_URL=https://metadata-staging.customer.example \
IDENTITY_CUSTOMER_METADATA_API_TOKEN="$CUSTOMER_METADATA_STAGING_TOKEN" \
IDENTITY_CONFORMANCE_TEST_IDENTITY_ID="$SYNTHETIC_TENANT_BOUND_IDENTITY_ID" \
IDENTITY_CONFORMANCE_TEST_CLIENT_ID=mdi_app_conformance_example \
node apps/identity-core/scripts/run-customer-metadata-conformance.mjs
```

The command performs real writes, rotations and revocations for synthetic metadata records. It exercises consent persistence, tenant isolation, state/code single-use under concurrency, expiry, token revocation, application and service-identity lifecycle, federation uniqueness and cleanup. It is restricted by the runner to `NODE_ENV=staging` or `test`, explicit `IDENTITY_ALLOW_CONFORMANCE_WRITES=true`, and reserved `mdi-conformance-*` fixtures. Never run it against a production tenant or real user identities. A successful report is a required input to customer-provider launch acceptance, not a substitute for independent tenant-isolation and restart testing.
