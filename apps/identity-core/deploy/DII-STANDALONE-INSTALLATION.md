# DII standalone installation (database-free)

This document describes the current standalone runtime boundary, not a production-ready capability claim. Standalone DII must operate without a DII-owned database, customer database, external IdP, metadata API, Redis service or external distributed rate-limiter service. The runtime package supplies the identity core, in-memory repositories and a bounded process-local account-security limiter.

DII is the native IAM and identity provider. Google, Microsoft Entra ID, Okta, Auth0 and other external login providers are optional federation connectors and are not required to run standalone DII. The current standalone runtime's missing native OAuth/OIDC issuance, JWKS and durable credential lifecycle are implementation gaps. Do not declare standalone launch-ready or process production identities until these gaps have been closed and the no-database credential, session, revocation, recovery and audit semantics have passed the approved conformance suite.

## Important durability boundary

Standalone mode is deliberately non-durable and single-instance:

- Process restart, container replacement or host loss clears locally stored identities, sessions, application/client registrations, organisations, service identities, OAuth authorization state and revocation state.
- Do not run multiple replicas, autoscaling, active-active failover or rolling replacement that temporarily runs two instances.
- Do not use this mode where durable identity records, reliable revocation across restarts, audit retention, account recovery or high availability are requirements.
- The local limiter is bounded and fails closed at capacity, but it is not distributed. Put DII behind a trusted network edge with abuse controls.
- Email verification, password reset and other capabilities requiring an unconfigured delivery or durable-state provider must remain unavailable; do not simulate delivery or durable storage.
- In the current implementation, OAuth/OIDC token issuance and JWKS are disabled in standalone mode. This is a release blocker for the full native IAM product contract, not an intended permanent limitation. A production-ready standalone profile must issue DII-native tokens using approved DII signing and credential-state semantics without requiring an external IdP or an unapproved persistence service.

If a customer needs durable identity state, choose the customer-owned PostgreSQL mode. MIS is a future mode only after its persistence contract and adapter conformance are complete.

## Configure

Copy `identity-standalone-production.env.example` to a protected runtime environment file. Set the issuer, token audiences and approved release ID. Do not configure a signing provider, signer shared secret or signing-key set for standalone mode: OAuth/OIDC token issuance, JWKS publication and federation are disabled. Keep the release approval flag false until the release has passed the normal review and the release owner has explicitly approved deployment.

Required explicit acknowledgements:

- `IDENTITY_STANDALONE_NON_DURABLE_ACKNOWLEDGE=true`
- `IDENTITY_STANDALONE_SINGLE_INSTANCE=true`

The production preflight rejects database URLs, customer identity/metadata providers, external rate-limiter providers, missing acknowledgement and multi-instance configuration. It does not require a signer in standalone mode. It requires the normal production release approval gate and a healthy built-in bounded local limiter.

## Run and verify

Use the normal immutable-image deployment process and private origin binding. The container must be restricted to one replica and exposed only through the intended trusted gateway/reverse proxy. Run:

```bash
npm run preflight
npm test
npm run smoke
```

The runtime logs a clear non-durable warning at startup. A successful health check proves the local limiter and runtime health checks are healthy; it does not prove data durability or multi-instance safety.

## Switching modes

Do not switch a live deployment from standalone to PostgreSQL or MIS by editing environment variables. Export/reconcile records where supported, apply the destination schema under its owner-controlled process, validate tenant and identity mapping, then perform a reviewed cutover. The standalone profile has no durable source of truth after its process exits.
