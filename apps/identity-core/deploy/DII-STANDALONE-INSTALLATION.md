# DII standalone installation (database-free)

This is the explicit standalone deployment profile. It installs DII without a customer database, customer OIDC provider, metadata API, Redis service or external distributed rate-limiter service. The runtime package supplies the identity core, in-memory repositories and a bounded process-local account-security limiter.

## Important durability boundary

Standalone mode is deliberately non-durable and single-instance:

- Process restart, container replacement or host loss clears locally stored identities, sessions, application/client registrations, organisations, service identities, OAuth authorization state and revocation state.
- Do not run multiple replicas, autoscaling, active-active failover or rolling replacement that temporarily runs two instances.
- Do not use this mode where durable identity records, reliable revocation across restarts, audit retention, account recovery or high availability are requirements.
- The local limiter is bounded and fails closed at capacity, but it is not distributed. Put DII behind a trusted network edge with abuse controls.
- Email verification, password reset and other capabilities requiring an unconfigured delivery or durable-state provider must remain unavailable; do not simulate delivery or durable storage.
- OAuth/OIDC token issuance and federation are disabled in standalone mode, so no signing provider is required. DII's local ephemeral key store is not exposed through JWKS or used to issue tokens. Durable modes enable managed signing.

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
