# DII delegated external-identity production integration

**This is an optional delegated/federation integration profile, not the general DII deployment model and not a prerequisite for DII operation.**

DII is itself an IAM and identity-provider platform. Its first-party mode uses
DII-native identity authority and does not require Google, Microsoft Entra ID,
Okta, Auth0 or another external IdP. Customers may optionally choose this
delegated profile when they explicitly want an existing external OIDC
authority to remain authoritative for their accounts.

For this selected profile only, customer identity and durable identity records
remain with the customer's chosen OIDC authority and configured metadata
adapter. The customer's identity authority may instead be its own application
and customer-owned database through the supported bundled adapters; that
database-backed integration does not require a third-party OIDC SaaS provider.
DII keeps only the state explicitly assigned to it by the selected adapters.
The rate limiter must be distributed when required by the selected runtime.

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
4. The live DII EC2 instance `i-0ecdbd413082e2c08` currently uses instance profile
   `MetaduskDIIProductionInstanceProfile`, whose role is
   `MetaduskDIIProductionRuntimeRole` (verified by read-only EC2/IAM inventory
   on 2026-12-25). Do not use the historical
   `MetaduskDIIandMTSProductionRole` name for this host. The current role has
   seven inline policies, including SSM core, DII secret access, signer/KMS
   permissions and the DII ECR pull policy. Keep any narrowly scoped legacy
   integration permissions only while their specific DII integration remains
   active; do not attach this role to the MTS EC2 host.
5. The DII ECR pull-only policy is already installed on
   `MetaduskDIIProductionRuntimeRole` (verified by read-only IAM inventory
   on 2026-12-25). Do not add or replace it. It grants image pull/describe
   access only for `metadusk/dii-production`; it grants no push or
   repository mutation.
6. After the provider-config secret exists and its JSON has passed the
   installer validation, add the narrowly scoped read policy from
   `deploy/iam/dii-production-provider-config-reader-policy.json` to the
   same DII instance role under an approved IAM change. It grants only
   GetSecretValue/DescribeSecret for that one provider-config secret.
7. From the deployed release directory, run

   `sudo python3 deploy/scripts/install-production-provider-config.py`.
   It validates the exact delegated profile, shared gateway issuer/callback,
   dedicated signer hostname, customer HTTPS endpoints, public signing-key
   metadata and key lengths. It writes `/etc/metadusk-dii/identity.env`
   atomically as root:root 0600. It does not print secret values. It leaves
   `IDENTITY_PRODUCTION_RELEASE_APPROVED=false` and a qualification-only
   release ID so provider qualification cannot authorize a release.
8. Create `/etc/metadusk-dii/image.env` from `deploy/image.env.example`.
   Set `DII_IMAGE` to the immutable ECR digest, `DII_SOURCE_COMMIT` to the exact
   40-character source commit recorded by the publisher, and retain
   `DII_BIND_ADDRESS=10.80.1.64`. Keep it root-owned, mode 0600. Port 8788
   must bind only to this private ENI; do not expose it publicly.
9. After an immutable image is published, run the live provider qualification:
   `sudo bash deploy/scripts/qualify-dii-production-providers.sh`.
   This runs against the selected digest without deploying it and does not
   require release approval. It checks OIDC discovery/JWKS, metadata API,
   distributed rate limiter, remote signer key agreement, and a synthetic
   Ed25519 sign/verify round-trip.
10. A production deployment requires a separately approved release ID and
   explicit authorization. Set `IDENTITY_PRODUCTION_RELEASE_APPROVED=true`
   and the approved `IDENTITY_PRODUCTION_RELEASE_ID` in the protected
   `identity.env`, then run the dry-run helper first:
   `sudo bash deploy/scripts/deploy-dii-production.sh --check`.
   Only after explicit deployment approval, run
   `sudo DII_PRODUCTION_DEPLOY_APPROVED=true bash deploy/scripts/deploy-dii-production.sh --apply`.
   The helper verifies the GitHub-signed SLSA provenance and SPDX SBOM attestations
   for the exact OCI digest, requires the provenance source commit to match
   `DII_SOURCE_COMMIT` on `main`, then runs static preflight and live provider
   qualification against that digest before replacing the running container.
   It verifies readiness on the private ENI and rolls back only the DII container/image.
   The host requires the GitHub CLI (`gh`) and an ECR login before attestation verification.
11. Once DII is healthy, install the existing dedicated private-tunnel
   credential without printing it:
   `sudo bash deploy/scripts/install-cloudflare-tunnel-credential.sh`.
   Install the hardened unit and start the connector:

   ```bash
   sudo install -o root -g root -m 0644 deploy/systemd/cloudflared-dii.service /etc/systemd/system/cloudflared-dii.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now cloudflared-dii.service
   sudo systemctl status cloudflared-dii.service --no-pager
   ```

   Keep the tunnel's catch-all 404 ingress and WARP routing disabled; do not
   add a customer-facing hostname or public ingress route.
12. Confirm the dedicated tunnel is healthy and the origin returns HTTP 200.
    Then run the DII-only VPC service qualification/cutover described below.
    The MTS service must pass its baseline checks before and after.

## Provider-config secret contract

The provider-config secret is a JSON object with exactly these keys; do not
add release-approval fields or database connection strings:

```text
NODE_ENV
PORT
HOST
IDENTITY_SELF_HOSTED_NETWORK_MODE
IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK
IDENTITY_AUTHORITY
IDENTITY_ISSUER
IDENTITY_TOKEN_AUDIENCES
IDENTITY_PERSISTENCE
IDENTITY_AUTO_MIGRATE
IDENTITY_CUSTOMER_TENANT_ID
IDENTITY_CUSTOMER_PROVIDER_MODULE
IDENTITY_CUSTOMER_METADATA_STORE_MODULE
IDENTITY_SIGNING_KEY_PROVIDER_MODULE
IDENTITY_SIGNER_URL
IDENTITY_SIGNER_SHARED_SECRET
IDENTITY_SIGNING_PUBLIC_KEYS_JSON
IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE
IDENTITY_CUSTOMER_METADATA_API_URL
IDENTITY_CUSTOMER_METADATA_API_TOKEN
IDENTITY_DISTRIBUTED_RATE_LIMITER_URL
IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN
IDENTITY_OIDC_ISSUER
IDENTITY_OIDC_CLIENT_ID
IDENTITY_OIDC_CLIENT_SECRET
IDENTITY_OIDC_REDIRECT_URI
IDENTITY_OIDC_SESSION_ENCRYPTION_KEY
IDENTITY_OIDC_SCOPES
```

The launch profile fixes `NODE_ENV=production`, `IDENTITY_AUTHORITY=customer`,
`IDENTITY_PERSISTENCE=memory`, `IDENTITY_AUTO_MIGRATE=false`,
`IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc`,
`IDENTITY_CUSTOMER_METADATA_STORE_MODULE=/app/adapters/http-customer-metadata-store.mjs`,
`IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:cloudflare-remote`, and
`IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=/app/adapters/http-distributed-rate-limiter.mjs`.
The installer also writes the fixed `IDENTITY_RUNTIME_PROFILE=delegated-production` value; it is not a customer secret and must not be omitted. The issuer and callback must remain on the shared gateway hostname; the signer
must use the dedicated `metadusk-dii-signer` Worker. Customer OIDC, metadata,
and rate-limiter endpoints and credentials must be real customer-owned values.
The installer rejects placeholders, extra keys, database settings, invalid
key material, and wrong gateway/signer hostnames.

After the provider-config secret exists and its JSON passes the installer validation, the only pending IAM policy operation is the narrowly scoped provider-config read policy. Perform it under an approved IAM change:

```bash
aws iam put-role-policy \
  --role-name MetaduskDIIProductionRuntimeRole \
  --policy-name DIIProductionProviderConfigReadOnly \
  --policy-document file://deploy/iam/dii-production-provider-config-reader-policy.json
```

The ECR policy is already present and grants read-only access to the DII production image repository. The provider-config policy grants read access only to the provider-config secret and must not be installed until that secret exists. The existing DII tunnel-token and other integration permissions are separate and must be preserved until their respective cutovers are complete.

## Cloudflare Workers VPC route

The customer-facing gateway remains the existing shared Worker and hostname:
https://metadusk-identity.metadusk.workers.dev

The gateway keeps its existing DII_BACKEND and MTS_BACKEND bindings. The
DII_BACKEND binding refers to VPC service
`01a24093-3777-7cd0-9dc0-e818b99174e2`.

Live AWS/Cloudflare inventory on 2026-12-18 confirms the DII host is EC2
`i-0ecdbd413082e2c08` in VPC `vpc-07d8cf9f4f9a6ea1f`
(`10.80.0.0/16`), subnet `subnet-00cd6eedd1ae2dcbe`, private ENI
`10.80.1.64`. Its security group has no ingress rules. The current DII VPC
Service still targets the launch-candidate container at `172.22.0.12:8788`
through the old shared tunnel `2223bd35-8b99-424b-961b-7c1e32d46ffb`;
that container is a staging-main image and must not be treated as the production
origin.

After a reviewed immutable production image is deployed and the host-bound
readiness endpoint returns HTTP 200, move the DII VPC Service to the dedicated
DII tunnel `47b5d02d-9106-4357-b6d2-5978cc84a4bb`, targeting the DII host's
private address `10.80.1.64:8788`. The deployment helper and Compose files
are pinned to this verified host address. The dedicated DII tunnel was
inactive at inspection; its remote configuration has now been sanitized to
a single catch-all `http_status:404` rule, with no public hostname ingress
and WARP routing disabled.

The MTS_BACKEND binding and its VPC service
`01a24093-3b3f-7492-8339-6ad95914c235` must not be changed. Its current
read-only baseline is host `172.21.0.5:8080` through tunnel
`af419555-24b2-4349-ae43-696d2e8d7684`. The cutover helper fingerprints and
re-checks this exact current baseline before and after the DII-only change.
Do not change the Worker hostname, create another customer-facing hostname,
or add a public ingress route for DII.

The dedicated DII tunnel remains private-only: its remote ingress is a
catch-all 404. Its connector runs as a hardened Docker container using the
already-present pinned cloudflared image digest; the credential is fetched
from the exact AWS Secrets Manager secret at service start and written
root-only. Start the connector only after the reviewed DII runtime is healthy.
Before updating the DII VPC Service, verify the dedicated tunnel is healthy
and the new origin readiness endpoint returns HTTP 200. After the DII service
update, verify the shared gateway's DII health and OIDC discovery endpoints
and verify MTS health and representative routes both before and after. The
automated cutover helper preserves and re-checks the exact MTS VPC service
configuration and rolls back only the DII VPC service if DII smoke tests fail.
Run it from a host that can reach the DII private ENI and has a narrowly scoped
Cloudflare API token:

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


## Customer database installation alternative

The delegated database-free profile above is one deployment option, not the only DII installation mode. Customers who choose to connect their own PostgreSQL database can use the adapters bundled with DII instead of implementing separate metadata and rate-limiter HTTP services.

Supported module selections:

- Metadata: `IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:postgres` with `IDENTITY_CUSTOMER_METADATA_DATABASE_URL`.
- Account-security rate limiting: `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:postgres` with `IDENTITY_RATE_LIMIT_POSTGRES_URL`, `IDENTITY_RATE_LIMIT_TENANT_ID` and a protected 32-byte base64url `IDENTITY_RATE_LIMIT_HMAC_KEY`.

The production preflight and Secrets Manager installer accept these built-in adapters. The installer writes only the selected optional settings. The DII package includes the PostgreSQL driver and SQL schema bundles; customers apply the schema under their own change-control process. DII never runs customer DDL or migrations automatically. The metadata and rate-limit URLs may point to the same customer database, but use least-privilege roles and the documented grants.

For the complete mode selection, limitations and MIS status, see [DII customer installation modes](../../../docs/installation/DII-INSTALLATION-MODES.md). MIS is under development and must not be configured as a current runtime dependency.
