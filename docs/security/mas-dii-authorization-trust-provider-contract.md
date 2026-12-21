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
The request body is bounded at 16 KiB. PostgreSQL remains the selected durable
authority for subject links, client/resource-to-organisation bindings, and
request replay markers.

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


## Reference production provider configuration

The repository's reference operator provider is
`apps/identity-core/src/dii-mas-production-trust-provider.mjs`. It is
loaded only when the authorization feature flag is explicitly enabled and
must be copied to an approved, root/runtime-owned deployment path before use.
It does not create or issue any certificate or key.

The reference provider requires these explicit environment values:

- `AWS_REGION`
- `IDENTITY_MAS_AUTHORIZATION_RESPONSE_KMS_KEY_ID` (AWS KMS alias/key selector)
- `IDENTITY_MAS_AUTHORIZATION_RESPONSE_KEY_ID` (stable RFC 9421 signature key ID)
- `IDENTITY_MAS_AUTHORIZATION_MAS_PEER_ID`
- `IDENTITY_MAS_AUTHORIZATION_TENANT_ID`
- `IDENTITY_MAS_AUTHORIZATION_MAS_KEY_ID`
- `IDENTITY_MAS_AUTHORIZATION_MAS_URI_SAN`
- `IDENTITY_MAS_AUTHORIZATION_MAS_CERT_SHA256`
- `IDENTITY_MAS_AUTHORIZATION_EXPECTED_AUTHORITY`
- `IDENTITY_MAS_AUTHORIZATION_TLS_KEY_FILE`
- `IDENTITY_MAS_AUTHORIZATION_TLS_CERT_FILE`
- `IDENTITY_MAS_AUTHORIZATION_TLS_CLIENT_CA_FILE`
- `IDENTITY_MAS_AUTHORIZATION_MAS_PUBLIC_KEY_FILE`

The TLS private-key file and MAS public-key file must be canonical absolute
paths without symlink traversal. The DII TLS private key must not be readable
by group or other users. The MAS public key is an Ed25519 PEM key. The
configured MAS certificate fingerprint and SPIFFE URI SAN must match the
actual TLS peer certificate exactly. The provider rejects cross-tenant
bindings, unknown key IDs, invalid certificates, and unapproved authorities.

The response signer calls AWS KMS with the DII workload's temporary IAM
credentials; long-lived static AWS access keys are not required. It signs the
exact RFC 9421 signing-string bytes using `ED25519_SHA_512` and independently
verifies the returned signature against the KMS public key before use.

The reference profile fixes parser clock tolerance at 5 seconds forward and
60 seconds delayed-message tolerance; it accepts signatures created within
the preceding 60 seconds, with at most a 60-second signed lifetime. DII
decisions expire 30 seconds after evaluation. These are initial operational
limits, not user-session or access-token lifetimes.

This reference provider remains unconfigured until MAS production identity,
tenant binding, public signing key, certificate fingerprint, DII TLS
certificate, private-key paths and internal authority are independently
confirmed. A missing or mismatched value is a startup/verification failure.


## Provisioned MAS request-signing key

A dedicated production MAS request-signing key now exists independently from the
DII response-signing key:

- KMS alias: `alias/metadusk-mas-dii-auth-request-active`
- Stable RFC 9421 signature key ID: `mas-dii-request-ed25519-v1`
- Public key parameter: `/metadusk/mas/production/dii-authorization/request-public-key-pem`
- Stable signature key ID parameter: `/metadusk/mas/production/dii-authorization/request-key-id`
- Prepared IAM policy: `MetaduskMASDiiAuthorizationRequestSigning`

The IAM policy is intentionally unattached until the MAS production runtime role
is identified. The DII provider's `IDENTITY_MAS_AUTHORIZATION_MAS_KEY_ID` must
be configured to `mas-dii-request-ed25519-v1` after the MAS peer and tenant
are registered. The KMS alias is configured separately in the MAS runtime as
`MAS_DII_REQUEST_SIGNING_KMS_KEY_ID`. Do not substitute the DII response key or a staging key.


## MAS public-key installation on DII

The DII repository includes
`apps/identity-core/deploy/install-mas-dii-public-key.sh` for installing the
MAS public verification key from Parameter Store after the DII instance role
has the scoped `ssm:GetParameter` permissions. Run it as root with an absolute
target path and the expected immutable RFC 9421 signature key ID:

```sh
AWS_REGION=eu-north-1 bash apps/identity-core/deploy/install-mas-dii-public-key.sh \
  /etc/metadusk-identity/mas-dii/mas-request-public.pem \
  mas-dii-request-ed25519-v1
```

The script checks the SSM key ID and algorithm, validates the PEM with OpenSSL,
confirms the key is Ed25519, rejects symlinked target paths, and atomically
installs a root-owned public-key file. It does not install client certificates,
change the listener, or enable the authorization feature flag.
