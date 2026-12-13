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
   Worker. Keep signer credentials in AWS Secrets Manager, not in this env
   file or the image.
5. Copy identity.production.env.example to
   /etc/metadusk-dii/identity.env, replace every placeholder, set the approved
   release ID, and restrict permissions to root.
6. Create /etc/metadusk-dii/image.env from image.env.example. Set DII_IMAGE
   to the immutable ECR digest and DII_BIND_ADDRESS to the dedicated DII
   host's private ENI address (currently 10.82.7.98). Keep it root-owned,
   mode 0600. The application must listen on this private address so the
   Workers VPC tunnel can reach it; do not expose port 8788 publicly.
7. Run the preflight and provider qualification against the exact image and
   production configuration:
   docker compose --env-file /etc/metadusk-dii/image.env -f deploy/docker-compose.production.yml run --rm --no-deps --entrypoint node identity scripts/self-hosted-preflight.mjs
   docker compose --env-file /etc/metadusk-dii/image.env -f deploy/docker-compose.production.yml run --rm --no-deps --entrypoint node identity scripts/qualify-production-providers.mjs
8. Start and verify:
   docker compose --env-file /etc/metadusk-dii/image.env -f deploy/docker-compose.production.yml up -d
   docker compose -f deploy/docker-compose.production.yml ps
   curl --fail http://10.82.7.98:8788/health/ready

## Cloudflare Workers VPC route

The customer-facing gateway remains the existing shared Worker and hostname:
https://metadusk-identity.metadusk.workers.dev

The gateway keeps its existing DII_BACKEND and MTS_BACKEND bindings. The
DII_BACKEND binding refers to VPC service
01a24093-3777-7cd0-9dc0-e818b99174e2. That service must be moved from the old
combined DII/MTS tunnel to the dedicated DII tunnel
47b5d02d-9106-4357-b6d2-5978cc84a4bb, targeting the dedicated DII host's
private address 10.82.7.98 on HTTP port 8788.

The MTS_BACKEND binding and its VPC service
01a24093-3b3f-7492-8339-6ad95914c235 must not be changed. MTS remains on its
existing tunnel and origin. Do not change the Worker hostname, create another
customer-facing hostname, or add a public ingress route for DII.

The dedicated DII tunnel has no customer-facing hostname ingress; its remote
ingress remains a catch-all 404. It exists only as the private transport used
by the DII Workers VPC Service. Start its connector only after the DII runtime
is healthy and its credential has been installed. Before updating the DII VPC
Service, verify the dedicated tunnel is healthy and the new origin readiness
endpoint returns HTTP 200. After the DII service update, verify the shared
gateway's DII health and OIDC discovery endpoints and verify MTS health and
representative routes both before and after. The automated cutover helper
preserves and re-checks the exact MTS VPC service configuration and rolls
back only the DII VPC service if DII smoke tests fail. Run it from a host that
can reach the DII private ENI and has a narrowly scoped Cloudflare API token:

    CLOUDFLARE_API_TOKEN=... npm run qualify:vpc-cutover -- --check

Only after the dedicated tunnel and origin are healthy, run the approved
cutover with DII_VPC_SERVICE_CUTOVER_APPROVED=true and --apply. This updates
only the existing DII VPC Service ID; it does not redeploy or reconfigure the
shared Worker, its hostname, or the MTS service.

## Provider qualification requirements

The example environment file is intentionally not production-ready. All
customer-owned OIDC, metadata API, distributed rate-limiter and signer values
must be supplied through the approved secret/configuration mechanism. Do not
substitute invented or example endpoints.

The qualification command validates the production profile, checks live
provider health, verifies the OIDC discovery/JWKS contract, checks metadata
and distributed limiter health, and performs a synthetic Ed25519 signing
round-trip. It reports check identifiers and pass/fail only; it never prints
tokens, keys, credentials or raw provider errors.

The metadata API must implement the complete DII metadata-store contract,
including atomic authorization-code redemption, one-time OIDC state
consumption, refresh-token rotation and revocation, and enforce tenant
isolation server-side. The distributed limiter must use shared atomic counters
across replicas and fail closed. The signer health endpoint must report the
same active key and key IDs as the configured public-key set.

## Safety invariants

- Production requires IDENTITY_PRODUCTION_RELEASE_APPROVED=true and a release ID.
- Exactly one customer authentication adapter is configured.
- Customer metadata, managed signing, and distributed rate-limit providers are
  mandatory and health-checked before serving traffic.
- IDENTITY_PERSISTENCE=memory; automatic migrations are disabled.
- Database connection variables are forbidden in this profile.
- No public listener or customer-facing tunnel hostname is added.
- Do not point this service at MTS resources or share the MTS host/profile.
- Rollback means restoring the previous immutable image digest and its
  matching provider configuration.
