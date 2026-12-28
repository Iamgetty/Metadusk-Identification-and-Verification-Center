# MAS ↔ DII production qualification

Status: implementation is present behind an explicit runtime-provider switch. This document is an operator checklist, not evidence that production credentials or endpoints have been configured.

## Hard architecture boundaries

- DII Identity Core remains database-free.
- The provider must connect to the already-approved DII identity-authority implementation. It must not introduce a second identity database, replay database, cache, or service.
- MAS owns credential verification and authentication sessions. DII owns identity authority and identity registration.
- The MAS registration listener is a dedicated internal HTTPS listener; do not put client-certificate enforcement on DII's public identity listener.
- Do not expose private keys, certificate PEM, database credentials, or provider secrets in GitHub Actions logs, repository variables, PR comments, or this document.

## Required DII provider module contract

Set `IDENTITY_MAS_REGISTRATION_ENABLED=true` and `IDENTITY_MAS_REGISTRATION_RUNTIME_MODULE` to a trusted, immutable module path available to the DII runtime. The module exports `createDiiMasRegistrationRuntimeProvider({ env })` and returns:

- `tlsOptions`: server private key, server certificate and trusted MAS client CA, obtained from approved secret/key custody; do not load PEM from source control.
- `registrationService.registerOrRecover(...)`: the existing DII identity-authority operation. It must be atomic and idempotent for the registration reference, enforce identity policy, and return only the established registration result contract.
- `registrationService.consumeServiceNonce({ scope, keyId, nonce, expiresAt, correlationId })`: atomic, durable, replay-safe nonce consumption in the same existing identity-authority boundary. Return true exactly once; false on replay/expired/invalid nonce. Do not implement this using process memory.
- `resolvePeerCertificate`: map the verified direct TLS peer certificate fingerprint/SAN to the active MAS workload identity; reject unknown, expired, revoked, or wrong-environment certificates.
- `resolveMasPublicKey`: resolve only active MAS Ed25519 HTTP-message-signing public keys and bind key IDs to the MAS service identity and environment.
- `diiSigningKeyProvider`: return the active DII Ed25519 signing key from approved custody, with key ID and active status.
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

The module itself obtains certificate/key material and trust roots from the approved secret manager / HSM / KMS integration. No generic PEM environment variables are prescribed because the approved custody system and its API have not yet been selected.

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

1. Approve a workload PKI profile: dedicated MAS client certificate, DII server certificate, issuing CA, rotation/revocation process, SAN/fingerprint identity mapping, environment separation.
2. Approve key custody: non-exportable or tightly controlled Ed25519 signing keys, key IDs, active/inactive rotation, audit logging, backup/recovery and revocation. Confirm the chosen KMS/HSM supports the required Ed25519 signing operation; do not assume all managed KMS products support it.
3. Implement and test the provider against the existing DII authority. Prove registration idempotency and atomic nonce consumption across concurrent processes/restarts.
4. Deploy DII listener privately in a non-production environment with the approved trust roots and key custody. Confirm public DII endpoints and the shared MTS Worker are unchanged.
5. Deploy the actual MAS runtime with its production-equivalent provider configuration and run a signed registration end-to-end against that DII listener.
6. Verify negative cases: untrusted/revoked certificate, wrong service identity, unknown/inactive signing key, altered body, duplicate nonce across replicas, expired/future signature, authority mismatch, clock skew, key rotation and DII unavailability.
7. Obtain an independent security assessment from a qualified reviewer who did not implement this channel. Require written findings and remediation evidence; self-review or passing CI is not a substitute.
8. Only after all gates pass: approve merge and production rollout separately, with rollback and monitoring.

## Evidence required to close the gates

- Provider module version/hash and passing provider contract tests.
- PKI design approval and certificate lifecycle evidence (never publish private material).
- Key custody/rotation/revocation evidence and audit trail.
- Proof that nonce consumption is atomic and durable in the existing authority.
- Deployed MAS-to-DII test report, including request/response correlation IDs and negative test results with secrets redacted.
- Independent reviewer identity/qualification, scope, dated report, severity list and closure evidence.

## Current status

Code and automated tests cover the protocol, dedicated mTLS listener, message signatures, body digests, replay-port integration and protocol-level end-to-end behavior. They do not prove that production PKI, key custody, an existing durable authority provider, deployed network path, or external security review exists. Keep the integration disabled until those operator-owned dependencies are supplied and qualified.
