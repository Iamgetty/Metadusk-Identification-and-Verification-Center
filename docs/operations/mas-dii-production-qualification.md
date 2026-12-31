# MAS ↔ DII production qualification

Status: implementation is present behind an explicit runtime-provider switch. This document is an operator checklist, not evidence that production credentials or endpoints have been configured.

## Hard architecture boundaries

- DII Identity Core remains database-free.
- The provider must connect to the already-approved DII identity-authority implementation. It must not introduce a second identity database, replay database, cache, or service.
- MAS owns credential verification and authentication sessions. DII owns identity authority and identity registration.
- The MAS registration listener is a dedicated internal HTTPS listener; do not put client-certificate enforcement on DII's public identity listener.
- Do not expose private keys, certificate PEM, database credentials, or provider secrets in GitHub Actions logs, repository variables, PR comments, or this document.

## First-party multi-tenant State Authority requirement

First-party production must use the multi-tenant State Authority runtime. Its registry factory is tenant-bound per call: the verified MAS request tenant selects a fresh registry scope through `stateAuthorityRuntime.forTenant(tenantId)`. Do not reuse the default `IDENTITY_DII_STATE_AUTHORITY_TENANT_ID` registry instances for all customer requests.

The MAS mTLS certificate authenticates the global MAS workload identity. The DII transport context is authority-scoped. The customer tenant is bound only after RFC 9421 signature and freshness verification, then every subject, client/resource, organisation, service-identity, policy and replay operation is resolved through the same tenant ID. State Authority remains the source of truth for whether that tenant/client/resource/subject tuple exists and is active.

This does not add a database or alter the Durable Object State Authority boundary. The configured State Authority tenant remains the health-check/administrative scope; customer tenant operations are dynamically scoped through `forTenant`.

## Required DII provider module contract

Set `IDENTITY_MAS_REGISTRATION_ENABLED=true` and `IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE` to a trusted, immutable module path available to the DII runtime. The module exports `createDiiMasRegistrationRuntimeProvider({ env })` and returns:

- `tlsOptions`: server private key, server certificate and trusted MAS client CA, obtained from approved secret/key custody; do not load PEM from source control.
- `registrationService.registerOrRecover(...)`: the existing DII identity-authority operation. It must be atomic and idempotent for the registration reference, enforce identity policy, and return only the established registration result contract.
- `registrationService.consumeServiceNonce({ scope, keyId, nonce, expiresAt, correlationId })`: atomic, durable, replay-safe nonce consumption in the same existing identity-authority boundary. Return true exactly once; false on replay/expired/invalid nonce. Do not implement this using process memory.
- `resolvePeerCertificate`: map the verified direct TLS peer certificate fingerprint/SAN to the active MAS workload identity; reject unknown, expired, revoked, or wrong-environment certificates.
- `resolveMasPublicKey`: resolve only active MAS Ed25519 HTTP-message-signing public keys and bind key IDs to the MAS service identity and environment.
- `diiSigningKeyProvider`: return `{ active: true, keyId, sign(bytes) }` for the active DII Ed25519 response key. Production signing must be KMS-backed; the private key must remain inside KMS and must never be returned to the Node process. The listener accepts a signer callback and enforces an exact 64-byte Ed25519 signature.
- `expectedAuthority`: exact authority (DNS name and port) used by MAS.
- `freshness`: explicit, bounded signature age and future clock skew.
- `healthCheck()`: fail closed if any trust root, identity mapping, signing key, durable authority operation, or certificate status source is unavailable.
- optional `close()`: release provider resources.

The application already validates the required provider methods and refuses to start when the feature is enabled but the provider is incomplete.

The built-in registration repository now calls the dedicated DII identity-state route for `registerMasIdentity`, `resolveMasIdentity` and `consumeMasServiceNonce`. Do not configure the superseded portable-identity route or a separate `IDENTITY_MAS_STATE_AUTHORITY_URL`/token. The same dedicated State Authority endpoint/token is shared with first-party DII provider composition.

## Environment contract

Required:
- `IDENTITY_DII_STATE_AUTHORITY_URL=<dedicated DII State Authority HTTPS origin>`
- `IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE=/run/metadusk-dii/secrets/state-authority-token`
- `IDENTITY_MAS_REGISTRATION_ENABLED=true`
- `IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE=<trusted absolute module path>`
- `IDENTITY_MAS_REGISTRATION_HOST=<private listener bind IP>`
- `IDENTITY_MAS_REGISTRATION_PORT=<private listener port>`

The repository now contains an operator trust-provider implementation at `apps/identity-core/deploy/providers/mas-dii-production-trust-provider.mjs`. Install it as a root-owned, non-writable operator module at `/etc/metadusk-dii/providers/mas-dii-production-trust-provider.mjs`; point both trust-module variables to that absolute path. It reads the DII server private key, server certificate and MAS client CA from explicit file paths, pins the approved MAS client certificate fingerprint and SPIFFE identity, resolves the approved MAS Ed25519 request key, and signs RFC 9421 response bytes directly with the dedicated DII MAS response-signing KMS key. It never loads private key bytes into the application from KMS.

Required provider configuration (all values must be supplied explicitly; there are no TTL or clock-skew defaults):
- `DII_MAS_TLS_PRIVATE_KEY_FILE`, `DII_MAS_TLS_CERTIFICATE_FILE`, `DII_MAS_TLS_CLIENT_CA_FILE`
- `DII_MAS_CLIENT_CERT_SHA256`
- `DII_MAS_REGISTRATION_AUTHORITY` and `DII_MAS_AUTHORIZATION_AUTHORITY` (exact private host:port values)
- `IDENTITY_MAS_REQUEST_KEY_ID=mas-dii-request-ed25519-v1`
- `IDENTITY_MAS_REQUEST_KEY_ALGORITHM=ED25519_SHA_512`
- `IDENTITY_MAS_REQUEST_PUBLIC_KEY_PEM` (public key only)
- `DII_MAS_REQUEST_MAX_AGE_SECONDS`, `DII_MAS_REQUEST_FUTURE_SKEW_SECONDS`
- `DII_MAS_RESPONSE_SIGNATURE_VALIDITY_SECONDS`, `DII_MAS_DECISION_VALIDITY_SECONDS`
- `AWS_REGION=eu-north-1`

The provider uses the existing DII runtime role's narrowly scoped `kms:Sign`, `kms:GetPublicKey`, and `kms:DescribeKey` permissions for the dedicated `metadusk-dii-mas-auth-response-active` key. It does not use the DII identity-token signer or the MAS access-token signer. Certificate/key files must be installed through the approved operator custody path; this PR does not install files, modify AWS/Cloudflare resources, change runtime secrets, or deploy either listener.

The DII State Authority token is loaded separately by `npm run configure:dii-state-authority`. This uses the existing SSM parameters in `eu-north-1`, validates the dedicated DII edge origin, writes the SecureString to an owner-only 0400 file and emits only the URL and token-file path in the environment file. The runtime rejects plaintext token environment variables in production. The loader is source-only until the SSM URL parameter is approved and changed from the shared Identity Worker to the dedicated DII edge; it never mutates Parameter Store. The dedicated DII systemd unit must run the loader as its service user and load `/run/metadusk-dii/state-authority.env` before starting Node. This PR does not alter or reuse the shared `metadusk-identity.service`.

The bind address must be private and reachable only by MAS workload networking. Security groups/network policy must deny public ingress. The service must not be routed through the shared public Cloudflare Worker.

## MAS side requirements

Configure the MAS runtime with:
- exact DII registration HTTPS endpoint ending in `/v1/mas/identities`;
- a workload mTLS client certificate and private key from approved custody;
- DII server CA trust bundle;
- active MAS Ed25519 message-signing key provider;
- active DII Ed25519 response-key resolver;
- explicit signature freshness policy.

The MAS transport already requires TLS verification, mTLS material, active signing key and DII response-key resolver. Never disable `rejectUnauthorized`.

## Release qualification sequence

1. Confirm the production workload PKI inputs are approved and available: dedicated MAS client identity, DII server identity, issuing CA, certificate-to-peer mapping, environment separation, and an actionable revocation/rotation mechanism.
2. Confirm the production Ed25519 signing and verification keys are approved, resolvable by key ID, bound to the correct MAS peer/environment, and have an operational activation/revocation path. Confirm the selected custody provider actually supports the required signing operation.
3. Implement and contract-test the operator providers against the existing DII State Authority. Prove registration idempotency and atomic durable nonce consumption across concurrent processes and restarts.
4. Deploy the DII listeners privately in a non-production environment with the approved trust roots and key custody. Confirm public DII endpoints and the shared MTS Worker are unchanged.
5. Deploy the actual MAS runtime with production-equivalent dependency configuration and run signed authentication, registration, subject resolution, and authorization requests end-to-end against DII.
6. Verify launch-critical negative cases: untrusted peer, wrong service identity, unknown/revoked signing key, altered request body, replayed nonce, expired/future signature, authority mismatch, and dependency unavailability. Keep each listener disabled/unready when any required trust dependency is unhealthy.
7. After launch qualification passes, approve merge and production rollout separately, with rollback and monitoring.

## Post-launch assurance (not a launch gate)

The independent security assessment is a post-launch assurance activity. Track it separately after the launch-critical integration, trust, persistence, and end-to-end checks above pass. It must not be represented as a prerequisite for the initial launch decision.

## Evidence required to close the gates

- Provider module version/hash and passing provider contract tests.
- PKI design approval and certificate lifecycle evidence (never publish private material).
- Key custody/rotation/revocation evidence and audit trail.
- Proof that nonce consumption is atomic and durable in the existing authority.
- Deployed MAS-to-DII test report, including request/response correlation IDs and negative test results with secrets redacted.
- Post-launch independent security assessment: reviewer identity/qualification, scope, dated report, severity list and closure evidence.

## Current status

Code and automated tests cover the protocol, dedicated mTLS listener, message signatures, body digests, replay-port integration and protocol-level end-to-end behavior. They do not prove that production PKI, key custody, an existing durable authority provider, deployed network path, or external security review exists. Keep the integration disabled until those operator-owned dependencies are supplied and qualified.
