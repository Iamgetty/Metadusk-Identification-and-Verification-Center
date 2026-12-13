# DII delegated production runtime

This profile runs DII without a DII-owned database or first-party Metadusk
account authority. Customer identity and durable identity records stay with
the customer's OIDC identity provider and remote metadata API. DII keeps only
process-local operational state. The rate limiter must be distributed.

## Release requirements

1. Build the image from the reviewed repository commit and publish it to the
   DII ECR repository. Deploy by immutable image digest, never a mutable tag.
2. Run the full identity-core test suite and metadata, signing, rate-limiter,
   and identity-provider conformance suites against the exact image.
3. Configure customer provider modules in /etc/metadusk-dii/providers. Files
   and parent directories must be root-owned and not group/world writable.
   Each adapter must expose healthCheck().
4. Configure the Cloudflare remote signing provider and dedicated DII signer
   endpoint. Keep signer credentials in the approved secret store, not in
   this env file or the image.
5. Copy identity.production.env.example to
   /etc/metadusk-dii/identity.env, replace every placeholder, set the approved
   release ID, and restrict permissions to root.
6. Run the preflight before starting the service:
   docker compose --env-file /etc/metadusk-dii/image.env -f deploy/docker-compose.production.yml run --rm --no-deps --entrypoint node identity scripts/self-hosted-preflight.mjs
7. Start and verify:
   docker compose --env-file /etc/metadusk-dii/image.env -f deploy/docker-compose.production.yml up -d
   docker compose -f deploy/docker-compose.production.yml ps
   docker compose -f deploy/docker-compose.production.yml logs --tail=100 identity

## Automated deployment

The dedicated-host deployment helper is
`deploy/scripts/deploy-dii-production.sh`. It validates root-owned
configuration, the explicit release ID, the production release gate, and an
immutable image digest scoped to the DII ECR repository.

Run it from the deployed identity-core release directory:

- `sudo bash deploy/scripts/deploy-dii-production.sh --check` validates the
  release configuration without pulling an image or changing containers.
- A real deployment requires both `--apply` and the separately supplied
  `DII_PRODUCTION_DEPLOY_APPROVED=true` environment variable.

The apply path authenticates to the regional ECR registry, pulls the immutable
image, runs production preflight, updates the image digest atomically, starts
the service, and verifies container health plus the local readiness endpoint.
If the replacement fails and a previous immutable image is running, it
restores that image digest and attempts to restart it. The helper never
activates Cloudflare Tunnel, changes DNS, or modifies IAM.

## Safety invariants

- Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true and a release ID.
- Exactly one customer authentication adapter is configured.
- Customer metadata, managed signing, and distributed rate-limit providers are
  mandatory and health-checked before serving traffic.
- IDENTITY_PERSISTENCE=memory; automatic migrations are disabled.
- Database connection variables are forbidden in this profile.
- The container binds only to host loopback. Cloudflare Tunnel is the only
   public ingress and must route to 127.0.0.1:8788.
- Do not point this service at MTS resources or share the MTS host/profile.
- Rollback means restoring the previous immutable image digest and its
  matching provider configuration.

## Customer OIDC and remote API contracts

The built-in OIDC adapter uses the customer's HTTPS discovery document and
authorization-code flow with PKCE S256. Configure the issuer, client ID,
client secret, HTTPS callback URI, and a dedicated 32-byte base64url session
encryption key through the approved secret/configuration mechanism. The
customer metadata API must durably implement the DII metadata contract.

The bundled HTTP metadata adapter calls POST
/v1/dii/metadata/{group}/{method} on the configured customer API. Requests
carry a bearer token and JSON body { tenantId, args }. Successful responses
must be JSON envelopes { ok: true, result: ... }. The health operation is
/v1/dii/metadata/system/health and must return
{ ok: true, result: { status: "ready" } }. Implement every required operation
in the metadata-store contract, including atomic authorization-code
redemption, one-time OIDC state consumption, refresh-token rotation, and
revocation. The API must enforce tenant isolation server-side.

The bundled distributed limiter sends POST requests to the configured HTTPS
endpoint. A check body is { operation: "check", input: ... }; health uses
{ operation: "health" }. Both responses must contain a boolean allowed field.
The backend must provide shared, atomic counters across all DII replicas and
fail closed when unavailable.

The example environment file uses placeholders. Replace them with the actual
customer endpoints and inject all tokens, OIDC secrets, encryption material,
and signer credentials from AWS Secrets Manager. Do not use the placeholder
values as production credentials.

## Cloudflare Tunnel activation

The host's cloudflared package and hardened systemd unit are installed separately
from the application container. Before starting the connector, install the
credential from the existing AWS Secrets Manager secret without printing it:

    sudo bash deploy/scripts/install-cloudflare-tunnel-credential.sh
    sudo systemctl daemon-reload
    sudo systemctl enable cloudflared-dii.service

The current remote tunnel configuration intentionally returns HTTP 404 for
all hostnames. After the DII issuer hostname is assigned in the correct
Metadusk-owned DNS zone, update the remotely managed tunnel ingress to route
that exact hostname to http://127.0.0.1:8788, retain a final http_status:404
rule, create/verify its proxied CNAME to the tunnel, then start the connector:

    sudo systemctl start cloudflared-dii.service
    sudo systemctl status cloudflared-dii.service --no-pager

Do not use a TradeMate hostname for the general Metadusk DII issuer. Keep the
connector stopped until the DII container is healthy and the approved public
hostname and DNS route are configured.

### Dedicated DII tunnel configuration

The dedicated tunnel ingress configurator is
`deploy/scripts/configure-dii-tunnel-ingress.mjs`. It is pinned in code to
the dedicated DII production tunnel ID and cannot target the existing shared
DII/MTS OIDC tunnel. It only configures the DII hostname to the loopback
application origin and retains a final 404 catch-all. It rejects TradeMate
hostnames and refuses to overwrite any unexpected existing ingress or enabled
WARP routing. It does not create DNS records or change IAM/Access policies.

Set `DII_ISSUER_HOSTNAME`, `CLOUDFLARE_ACCOUNT_ID`, and a narrowly scoped
`CLOUDFLARE_API_TOKEN` in the operator environment. The token must be scoped
to edit tunnel configuration for the dedicated tunnel only.

- `node deploy/scripts/configure-dii-tunnel-ingress.mjs --check` reads the
  current dedicated tunnel configuration and validates the proposed route
  without changing Cloudflare.
- Applying requires both `--apply` and
  `DII_TUNNEL_CONFIG_APPROVED=true`.

The hostname must already belong to an approved Metadusk-owned DNS zone.
Configure and verify its proxied CNAME separately; this helper intentionally
does not modify DNS. Keep the connector stopped until the DII app is healthy
and the public hostname/DNS route has been approved and verified.
