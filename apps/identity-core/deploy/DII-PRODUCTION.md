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
3. Create the JSON secret `metadusk/dii/production/provider-config` in
   AWS Secrets Manager. It must contain exactly the provider configuration
   keys defined by `deploy/scripts/install-production-provider-config.py`.
   Required groups are: production runtime profile; customer tenant and token
   audience; customer-owned OIDC issuer/client credentials and callback;
   customer-owned metadata API URL/token; customer-owned distributed
   rate-limiter URL/token; dedicated signer Worker URL/shared secret/public
   key set; and OIDC session encryption key. Never put these values in Git,
   image layers, command-line arguments, or chat.
4. Add the narrowly scoped read policy from
   `deploy/iam/dii-production-provider-config-reader-policy.json` to
   `MetaduskDIIProductionRuntimeRole` as a separate inline policy. It grants
   only GetSecretValue/DescribeSecret for that one provider-config secret.
   The role's existing ECR pull and tunnel-token permissions remain intact.
5. From the deployed release directory, run
   `sudo python3 deploy/scripts/install-production-provider-config.py`.
   It validates the exact delegated profile, shared gateway issuer/callback,
   dedicated signer hostname, customer HTTPS endpoints, public signing-key
   metadata and key lengths. It writes `/etc/metadusk-dii/identity.env`
   atomically as root:root 0600. It does not print secret values. It leaves
   `IDENTITY_PRODUCTION_RELEASE_APPROVED=false` and a qualification-only
   release ID so provider qualification cannot authorize a release.
6. Create `/etc/metadusk-dii/image.env` from `deploy/image.env.example`.
   Set `DII_IMAGE` to the immutable ECR digest and retain
   `DII_BIND_ADDRESS=10.82.7.98`. Keep it root-owned, mode 0600. Port 8788
   must bind only to this private ENI; do not expose it publicly.
7. After an immutable image is published, run the live provider qualification:
   `sudo bash deploy/scripts/qualify-dii-production-providers.sh`.
   This runs against the selected digest without deploying it and does not
   require release approval. It checks OIDC discovery/JWKS, metadata API,
   distributed rate limiter, remote signer key agreement, and a synthetic
   Ed25519 sign/verify round-trip.
8. A production deployment requires a separately approved release ID and
   explicit authorization. Set `IDENTITY_PRODUCTION_RELEASE_APPROVED=true`
   and the approved `IDENTITY_PRODUCTION_RELEASE_ID` in the protected
   `identity.env`, then run the dry-run helper first:
   `sudo bash deploy/scripts/deploy-dii-production.sh --check`.
   Only after explicit deployment approval, run
   `sudo DII_PRODUCTION_DEPLOY_APPROVED=true bash deploy/scripts/deploy-dii-production.sh --apply`.
   The helper runs static preflight and live provider qualification against
   the candidate digest before replacing the running container; it verifies
   readiness on the private ENI and rolls back only the DII container/image.
9. Once DII is healthy, install the existing dedicated private-tunnel
   credential without printing it:
   `sudo bash deploy/scripts/install-cloudflare-tunnel-credential.sh`.
   Install the hardened unit from `deploy/systemd/cloudflared-dii.service`,
   reload systemd, then enable/start `cloudflared-dii.service`. Keep the
   tunnel's catch-all 404 ingress and WARP routing disabled; do not add a
   customer-facing hostname or public ingress route.
10. Confirm the dedicated tunnel is healthy and the origin returns HTTP 200.
    Then run the DII-only VPC service qualification/cutover described below.
    The MTS service must pass its baseline checks before and after.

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
