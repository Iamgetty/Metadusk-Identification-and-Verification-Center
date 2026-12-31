# MAS-to-DII authorization trust-provider contract

Status: implementation contract only. This document does not approve production trust material or enable the listener.

The opt-in DII authorization listener is disabled unless
`IDENTITY_MAS_AUTHORIZATION_ENABLED=true`. When enabled, the operator supplies
an absolute, trusted module path through
`IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE`. The module must export
`createDiiMasAuthorizationTrustProvider({ env })`.

The provider is executable deployment code, not tenant input. It is loaded
through `loadTrustedOperatorModule`, which requires an absolute regular file,
no symbolic-link traversal, and root/runtime ownership with no group/world
write permission on the file or its parent directory.

## Multi-tenant transport binding

The MAS workload certificate identifies the global production MAS service, not one customer tenant. Therefore `authenticateTransport(requestContext)` must return an authority-scoped context such as `{ authorityId, environment: 'production' }`; it must not infer a customer `tenantId` from an unverified header, URL, or JSON body.

The DII exchange verifies the exact RFC 9421 request signature and freshness first. Only after verification does it bind the signed body `tenantId`. The first-party State Authority runtime then resolves every registry through `stateAuthorityRuntime.forTenant(tenantId)`. Subject references, client/resource contexts, organisation memberships, service identities, authorization policies and replay records must all be read or consumed through that same tenant scope.

Do not reuse one tenant-bound registry instance for requests from another tenant. Do not derive tenant scope from forwarded headers. The signed tenant is accepted only after the MAS peer identity, request target, key binding, signature and freshness have all passed; the State Authority remains authoritative for the tenant/client/resource/subject records.

The legacy tenant-pinned transport context remains supported for a dedicated single-tenant installation. First-party production must use the authority-scoped multi-tenant path.

## Required provider contract

The returned provider must expose all of the following:

- `tlsOptions`: Node HTTPS server `key`, `cert`, and `ca`. The listener
  enforces client-certificate requests, rejects untrusted client certificates,
  and pins the minimum TLS version to TLS 1.2. The provider is responsible for
  sourcing and protecting the server private key, server certificate chain,
  and approved MAS client CA bundle.
- `authenticateTransport(requestContext)`: authenticate the actual TLS
  connection and return both `peerIdentity` and `tenantContext`. Do not derive
  either from forwarded headers, request JSON, or an untrusted host value.
- `validatePeerIdentity(peerIdentity, tenantContext)`: return exactly
  `true` only when the authenticated peer is the approved MAS service for
  that tenant.
- `validateRequestTarget(request, tenantContext)`: return exactly `true`
  only for the approved internal DII authority and request target.
- `resolveTrustedKey({ keyId, algorithm, peerIdentity, tenantContext })`:
  resolve the active MAS Ed25519 public verification key for that peer and
  tenant. Unknown, revoked, expired, or cross-tenant keys must not resolve.
- `verifySignature({ key, signature, signingString, algorithm, keyId,
  peerIdentity, tenantContext })`: perform Ed25519 verification and return
  exactly `true` only on a valid signature.
- `now()`: return a valid `Date` from the trusted runtime clock.
- `clockSkew`: explicit non-negative `forward` and `delay` values for the
  RFC 9421 parser. No default is supplied.
- `validateFreshness({ created, expires, now })`: return exactly `true`
  only when the signed creation/expiry interval satisfies the approved
  freshness policy. The policy must define its accepted lifetime and clock
  tolerance; the code does not invent either.
- `resolveResponseSigning({ requestContext, transport })`: return
  `{ keyId, signer, created, expiresAfter }`. The signer accepts the exact
  RFC 9421 signing-string bytes and returns Ed25519 signature bytes. Response
  key custody, active-key selection, rotation overlap, signing time and
  response-signature expiry must be approved and implemented by the provider.
- `createDecisionWindow({ now })`: return the DII decision validity window
  required by the authorization decision service. No decision TTL is assumed.
- `healthCheck()`: return exactly `true` only when all required trust,
  certificate, signing and key-resolution dependencies are usable.
- Optional `close()`: release provider-owned handles and resources on shutdown.

## Listener configuration

When enabled, the following values are mandatory and have no defaults:

- `IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE`: absolute trusted provider-module path.
- `IDENTITY_MAS_AUTHORIZATION_HOST`: explicit IP address to bind.
- `IDENTITY_MAS_AUTHORIZATION_PORT`: explicit TCP port from 1 through 65535.
- `IDENTITY_MAS_AUTHORIZATION_ENABLED=true`: explicit opt-in switch.

The listener exposes only `POST /v1/mas/authorization/decision`, on a
dedicated HTTPS server, separate from the browser-facing identity listener.
The request body is bounded at 16 KiB. In the first-party standalone DII
profile, durable subject links, client/resource-to-organisation bindings, and
request replay markers must use the existing DII State Authority composition.
Do not introduce PostgreSQL, a second database, process-local state, or a
separate replay store for this profile. The runtime receives exactly one
qualified durable composition and fails closed if it is unavailable.

## Required approval before activation

The operator must supply and independently review the production values and
operational controls for:

1. MAS client certificate issuance, SAN/EKU identity, CA trust, revocation,
   renewal and rotation.
2. DII server certificate issuance, DNS/authority binding and private-key custody.
3. MAS Ed25519 key registration, tenant/peer binding, revocation and rotation.
4. DII response-signing key custody, rotation and JWKS/trust distribution.
5. Request freshness and parser clock-skew policy.
6. DII authorization-decision validity window.
7. Internal listener address, port, network policy and observability.

No certificate, key, tenant, authority, URL, TTL, clock-skew allowance, or
production environment value is defined by this contract. A missing or
unhealthy dependency must keep the listener unavailable. Do not enable this
listener in production solely because CI passes.
