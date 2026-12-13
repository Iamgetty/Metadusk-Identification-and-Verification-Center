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
changes the shared Cloudflare Worker gateway, its hostname, or MTS routing.

## Safety invariants

- Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true and a release ID.
- Exactly one customer authentication adapter is configured.
- Customer metadata, managed signing, and distributed rate-limit providers are
  mandatory and health-checked before serving traffic.
- IDENTITY_PERSISTENCE=memory; automatic migrations are disabled.
- Database connection variables are forbidden in this profile.
- The container binds only to host loopback. Public requests enter through the
  existing shared Cloudflare Worker gateway.
- DII and MTS keep separate backend bindings and service origins. Do not point
  DII at MTS resources or change the MTS binding, service, host, or profile.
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

## Shared Cloudflare Worker gateway

DII and MTS are published through the existing shared Worker hostname:
`https://metadusk-identity.metadusk.workers.dev`.

The Worker is the public gateway and already has two distinct VPC service
bindings: `DII_BACKEND` and `MTS_BACKEND`. Keep this hostname and Worker
script in place. Requests are dispatched by the Worker to the corresponding
backend; the DII application must remain behind its DII backend binding.

Before enabling the new DII runtime, qualify the existing `DII_BACKEND`
binding against the dedicated DII origin and verify end-to-end routing through
the shared Worker hostname. Preserve `MTS_BACKEND` exactly as configured and
run an MTS health/smoke check before and after any DII binding change. Do not
create a second public issuer hostname, add a separate customer-facing
Cloudflare Tunnel route, change DNS, or modify MTS routing as part of DII
deployment.

The dedicated DII tunnel and its fail-closed configuration are separate
infrastructure and are not the public gateway for this shared-hostname
architecture. Leave that connector stopped unless a separately approved
operational requirement explicitly needs it. The existing Cloudflare remote
signer Worker is also separate from the public gateway.

## Release verification

A launch is complete only after all of the following pass:

1. The exact reviewed source commit is built, scanned, tested, and published
   to the dedicated immutable DII ECR repository.
2. The dedicated DII host passes production preflight and reports healthy.
3. The existing shared Worker's `DII_BACKEND` binding reaches that DII runtime.
4. Public DII health and OIDC discovery checks pass through the shared Worker
   hostname, including the intended DII route.
5. MTS health and representative routes continue to pass through the same
   hostname with no regression.
6. The release digest, source commit, test results, and smoke-test evidence
   are recorded. No placeholder provider values may remain in production.
