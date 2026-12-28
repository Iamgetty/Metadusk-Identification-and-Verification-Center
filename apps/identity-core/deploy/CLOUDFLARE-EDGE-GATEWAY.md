> **Scope clarification (2026-12-27):** This document describes the shared `metadusk-identity` gateway, which also carries MTS traffic. It is not the dedicated DII public edge. The dedicated DII edge is `metadusk-dii-edge`; its repository source is `../cloudflare/dii-edge-worker.mjs`. Follow [the canonical DII launch path](../../../docs/launch/DII-CANONICAL-LAUNCH-PATH.md) for the first-party DII route. Do not modify the shared gateway or MTS bindings as part of DII launch.

# Metadusk Identity shared Cloudflare gateway

The `metadusk-identity` Worker is a stateless edge router. It stores no
identities, credentials, sessions, MFA secrets, verification evidence, provider
jobs or durable metadata.

## Public routing

The public entry point remains the account-managed Workers subdomain:

- `https://metadusk-identity.metadusk.workers.dev`

One hostname serves the independently deployed DII and MTS services, plus a reserved internal DII state-authority path:

- DII: all ordinary paths outside `/mts/` and `/internal/dii-state-authority/`.
- MTS: paths below `/mts/`; the Worker strips this prefix before forwarding.
- DII state authority: `POST /internal/dii-state-authority/v1/dii/identity-state/{operation}`; the Worker strips the reserved prefix and forwards only through the dedicated `DII_STATE_AUTHORITY` Worker service binding to `metadusk-dii-state-authority`.

The Worker and its hostname are shared infrastructure. DII and MTS backends
must remain isolated and use their own VPC Service and tunnel.

## Required production topology

The following is the target production topology after DII runtime health is
verified and the controlled DII-only VPC cutover is completed:

- `DII_BACKEND` -> existing VPC Service
  `01a24093-3777-7cd0-9dc0-e818b99174e2`, HTTP port `8788`, host
  `10.82.7.98`, over the dedicated tunnel
  `metadusk-dii-production-vpc`
  (`47b5d02d-9106-4357-b6d2-5978cc84a4bb`).
- `MTS_BACKEND` -> existing VPC Service
  `01a24093-3b3f-7492-8339-6ad95914c235`, HTTP port `8080`, host
  `172.21.0.5`, over the existing tunnel
  `metadusk-identity-vpc`
  (`2223bd35-8b99-424b-961b-7c1e32d46ffb`).

The DII and MTS VPC Services are separately scoped to one private host and
HTTP port each. The shared Worker, public hostname, and MTS VPC Service must
not be replaced or reconfigured during DII deployment.

## Observed pre-cutover state (2026-12-15)

The live Cloudflare configuration has not yet reached the target topology:

- The DII VPC Service currently points to `172.22.0.10:8788` over
  `metadusk-identity-vpc`; this is not the dedicated production EC2 origin.
- The MTS VPC Service points to `172.21.0.5:8080` over
  `metadusk-identity-vpc`.
- `metadusk-identity-vpc` is healthy and has active connectors.
- `metadusk-dii-production-vpc` is inactive and has no active connections.
  Its current remote ingress configuration still contains the legacy
  `dii-aws-oidc-prod.trademate.cfd` and
  `dii-aws-oidc-token.trademate.cfd` hostname routes to
  `10.82.7.98:8788`.

Treat this as configuration drift, not a completed production cutover.
Before enabling the dedicated production tunnel, remove the legacy public
hostname ingress entries and retain only the catch-all `http_status:404`
ingress rule; keep WARP routing disabled. Do not expose DII through a public
tunnel hostname.

## Private backend connectivity

The public DII/MTS backends use Cloudflare Workers VPC Service bindings, not public backend URLs. The internal DII state-authority path uses a separate Worker-to-Worker service binding; it must never fall through to either VPC service. Cloudflare Tunnel carries
traffic from Cloudflare to the connector over its outbound encrypted
connection. No service port is published publicly on the EC2 host and no
backend public DNS name is required.

The dedicated DII connector runs on the DII production host and connects only
the DII API network. The existing `metadusk-identity-vpc` connector and MTS
network remain unchanged. Do not bridge the DII and MTS Docker networks, and
do not expose PostgreSQL, Mailpit, the MTS parser sidecar, or any other
internal service through Workers VPC.

## Health behavior

- `/health/live` reports only that the edge Worker is executing.
- `/health/edge` reports edge configuration presence.
- `/health/ready` is ready only when both private backend `/health/ready`
  endpoints succeed.
- `/mts/health/ready` maps to MTS `/health/ready`; this is runtime readiness,
  not approval to submit live verification jobs.
- MTS's separate `/health/verification-ready` and its no-persistence release
  guard remain authoritative for verification activation.

Missing bindings or unavailable backends fail closed with HTTP 503. There is no
fallback from one service to the other. Runtime readiness is not production
qualification.

## Security behavior

- Ordinary DII and MTS requests use only their matching VPC Service binding.
- The reserved DII state-authority path uses only `DII_STATE_AUTHORITY`; if that binding is absent, the gateway returns 503 and never falls back to DII or MTS.
- The state-authority request must be POST-only, carry the DII service bearer token, and never forward browser cookies. The state-authority Worker independently validates the bearer token and operation allowlist.
- Client-supplied `Forwarded`, `X-Forwarded-*`, and `X-Real-IP` values are
  removed; the gateway sets trusted host/protocol metadata.
- Hop-by-hop headers, including headers nominated by `Connection`, are removed.
- Internal redirects are rewritten to the public hostname and retain the
  `/mts` prefix for MTS.
- Authorization and session-cookie headers are forwarded. Responses are
  `no-store`.
- No public backend URL, public inbound security-group rule, new paid AWS
  resource, or TradeMate infrastructure is introduced.

## DII production connector installation

The dedicated production tunnel credential is stored only in AWS Secrets
Manager as `metadusk/dii/production/cloudflare-tunnel-token`. The dedicated
DII EC2 runtime role may read only this tunnel-token secret. Never pass the
token as a command-line argument, print it, or commit it.

After the DII application passes its private origin health checks:

1. Run `sudo bash deploy/scripts/install-cloudflare-tunnel-credential.sh`
   from the DII release directory. It writes the token to
   `/etc/cloudflared-dii/token` with restricted ownership and permissions.
2. Install
   `deploy/systemd/cloudflared-dii.service` as
   `/etc/systemd/system/cloudflared-dii.service`.
3. Run `sudo systemctl daemon-reload` and
   `sudo systemctl enable --now cloudflared-dii.service`.
4. Verify that the dedicated tunnel is healthy and the DII origin remains
   private. Its remote ingress must contain only the catch-all 404 rule and
   WARP routing must remain disabled.
5. Update only the existing DII VPC Service to the target host and dedicated
   tunnel listed above. Preserve the MTS VPC Service byte-for-byte.
6. Verify DII health and OIDC discovery through the shared Worker, then verify
   MTS health and representative MTS routes both before and after the DII-only
   cutover. Roll back only the DII VPC Service if DII smoke tests fail.

The SSM parameter
`/metadusk/nonprod/cloudflare/metadusk-identity-vpc-token` belongs to the
existing non-production/shared `metadusk-identity-vpc` connector. It is not
the credential source for the dedicated DII production tunnel.

## Required shared Worker binding update

Add one service binding to the existing `metadusk-identity` Worker without changing either VPC Service binding:

- Binding name: `DII_STATE_AUTHORITY`
- Service: `metadusk-dii-state-authority`
- Environment: `production`

The shared origin `https://metadusk-identity.metadusk.workers.dev` remains the gateway for the shared/delegated DII and MTS routes described in this document. It is **not** the first-party standalone State Authority client origin. The first-party Node runtime must use the dedicated DII edge origin `https://metadusk-dii-edge.metadusk.workers.dev` for `IDENTITY_DII_STATE_AUTHORITY_URL`; its adapter adds `/internal/dii-state-authority/` and the dedicated edge forwards only through its `DII_STATE_AUTHORITY` service binding. The current SSM parameter `/metadusk/dii/production/state-authority-url` still points at the shared origin and must be updated under an approved production configuration change before first-party runtime cutover. Load the existing SecureString token from `/metadusk/dii/production/state-authority-token` with `npm run configure:dii-state-authority`; it writes a 0400 token file and non-secret environment file. The Node runtime reads `IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE`; never place the value in this document, Git, logs or ordinary variables. The token-to-Worker match remains to be verified without exposing the value.

This binding is isolated from `DII_BACKEND` and `MTS_BACKEND`; do not change either existing binding or the MTS route. The live binding and secrets are not changed by this source PR.

## Tests

Run `node --test apps/identity-core/test/cloudflare-worker.test.mjs`.
The tests cover independent routing, prefix stripping, no cross-service
fallback, aggregate readiness, fixed origins, header sanitation, redirect
rewriting and generic backend failure behavior. These are synthetic tests,
not live deployment evidence.
