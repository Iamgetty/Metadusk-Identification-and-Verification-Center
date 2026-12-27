> **Historical snapshot — superseded for current launch status (2026-12-27).** This file records a December 18 point-in-time inspection. Later Cloudflare/AWS provisioning changed the State Authority, signer, audit-witness and DII edge state. Use [the canonical DII launch path](../launch/DII-CANONICAL-LAUNCH-PATH.md) for the current inventory and launch sequence; do not treat the historical “not deployed/not configured” statements below as current.

> **CURRENT-DESIGN OVERRIDE — owner decision 2026-12-16.** This 2026-12-18 inventory contains historical State Authority, audit-witness, Durable Object and gateway-binding observations that are not approved requirements. They are not launch blockers to resolve by provisioning secrets or infrastructure. Do not create or activate a State Authority, audit witness, Durable Object namespace, backup archive, or related token. The approved architecture is documented in [DII standalone identity architecture](../../apps/identity-core/deploy/DII-STANDALONE-PORTABLE-CREDENTIAL-ARCHITECTURE.md). The KMS signer remains signing-only. This checkpoint is retained as a historical observation; re-verify all live resources before any future operational action.

---

# DII launch state — 2026-12-18

This is a live inventory checkpoint, not a production release approval.

## AWS runtime observed

- DII EC2: `i-0ecdbd413082e2c08`, running, SSM Online, `t3.small`.
- The instance profile currently attaches `MetaduskDIIandMTSProductionRole`. Its existing SSM, DII tunnel-token and MTS Persona integration permissions were inspected. It initially lacked ECR pull permissions; the least-privilege `DIIProductionEcrPullOnly` inline policy has now been applied and verified. The host successfully obtained an ECR authorization token and listed only the DII production repository's immutable release tags.
- DII VPC: `vpc-07d8cf9f4f9a6ea1f`, CIDR `10.80.0.0/16`; subnet `subnet-00cd6eedd1ae2dcbe`, CIDR `10.80.1.0/24`.
- DII private ENI: `10.80.1.64`; public IPv4 `13.60.48.144`. The attached security group has no ingress rules. Root EBS is encrypted.
- The host has Docker and AWS CLI, but no host-installed `cloudflared` binary. The existing shared tunnel connector is a Docker container.
- The active DII Workers VPC origin is the launch-candidate container at `172.22.0.12:8788`, using image `metadusk-identity-first-party:staging-main-33bcd72` (source commit `33bcd72bed099d3b283d216f241a3b548ad14b08`). Its private `/health/live`, `/health/ready`, and OIDC discovery probes returned HTTP 200.
- The separate DII main container at `172.22.0.11` is also running the same staging image. Older containers tagged `release-b0aab80` and `release-1fc46f5` are from 2026-12-08 and are not the current reviewed main build.
- Staging PostgreSQL, Mailpit and DII egress containers remain on the host. Do not remove or repurpose them as part of production cutover.

## Cloudflare state observed and changes applied

- The existing shared Worker remains `metadusk-identity.metadusk.workers.dev`.
- The Worker is deployed on version `ad72c53d-3b75-4dec-9147-54f01a0d8bfe` at 100% traffic, deployment `27c0a7d4-de81-4f80-ab73-a4a0b4cc67a2`.
- Existing `DII_BACKEND` and `MTS_BACKEND` VPC bindings were preserved. A new isolated `DII_STATE_AUTHORITY` service binding points to `metadusk-dii-state-authority`; its gateway path is `/internal/dii-state-authority/`, POST-only, cookie-stripping, and fails closed if the binding is absent.
- Dedicated DII tunnel `47b5d02d-9106-4357-b6d2-5978cc84a4bb` remains inactive with no connections. Its remote ingress was sanitized to one catch-all `http_status:404` rule; no public hostname routes remain and WARP routing is disabled.
- Current DII VPC Service `01a24093-3777-7cd0-9dc0-e818b99174e2` still targets `172.22.0.12:8788` through old shared tunnel `2223bd35-8b99-424b-961b-7c1e32d46ffb`. It has not been cut over.
- Current MTS VPC Service baseline remains `172.21.0.5:8080` through tunnel `af419555-24b2-4349-ae43-696d2e8d7684`. Do not change it during DII work.

## State Authority and witness

- The dedicated State Authority Worker is deployed, but its secret inventory currently contains only `DII_SIGNER_SHARED_SECRET`.
- `DII_STATE_AUTHORITY_TOKEN`, `DII_AUDIT_WITNESS_URL`, and `DII_AUDIT_WITNESS_TOKEN` are not configured.
- The AWS audit-witness Lambda, DynamoDB table, immutable S3 archive and witness token secret are not deployed.
- The active DII staging container does not expose `IDENTITY_MAS_STATE_AUTHORITY_URL` or `IDENTITY_MAS_STATE_AUTHORITY_TOKEN` environment-variable names. The new gateway route is therefore plumbing only until the backend and authority secrets are configured.
- Durable Object backup/export, restore drill and independent security/privacy assessment remain unqualified.

## Release and cutover disposition

- The production-image publisher workflow qualified the current repository code on PR #298, but its publish job was skipped. Existing ECR release tags from 2026-12-15 predate the current merged DII changes and must not be substituted for a new reviewed image.
- The DII production deployment helper previously targeted the wrong private IP (`10.82.7.98)). This code branch corrects it to the observed host `10.80.1.64` and updates the first-party Compose binding.
- The DII tunnel installer and systemd unit are updated to retrieve the tunnel token from the exact AWS Secrets Manager secret and run the already-present cloudflared image by immutable digest in a hardened Docker container. The connector has not been started.
- Production image publication remains behind the explicit `PUBLISH-DII-PRODUCTION-IMAGE` workflow approval. Production deployment and VPC cutover remain separate approval steps. Do not route the staging image through the dedicated production tunnel.

No MTS resources, Worker bindings, tunnel configuration, AWS resources or routes were changed by the DII gateway/tunnel work except the isolated DII gateway binding and the inactive DII tunnel's catch-all-only configuration described above.


---

# DII launch state refresh — 2026-12-25

This is a read-only launch checkpoint. It does not authorize production deployment, provider activation, route changes or customer traffic.

## Repository and build evidence

- Current `main`: `3ad55db70839a78bfcfda071ac9dd058363b8ad7`.
- PR #484 (runner report/profile binding and output minimization) merged to this SHA. Its exact-head checks completed with 29 successes, one skipped and no failures.
- Post-merge Verification Platform CI run [#51759662193](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/actions/runs/51759662193) completed successfully; the commit check-run summary reports 12 successful checks and no failures.
- The existing immutable ECR image `release-dii-production-20261223-f4bed2b9` is digest `sha256:1f4b3ccdd2d7c965cea540068adb9885259545d0020ab9a4d36ba6927a2e42cc`. It was built from source commit `f4bed2b9d93bf6d007fb2de6a0748bc1ed3cf469` (PR #438), not the current `main` SHA. Its ECR scan completed; the API returned no severity-count entries. This image is not provenance-matched to current main and must not be treated as the final release artifact.
- No image publication for current main and no production container deployment are evidenced by this checkpoint.

## AWS DII host and provider configuration

- The DII EC2 host `i-0ecdbd413082e2c08` is running, EC2 system and instance status checks are OK, and SSM reports Online. This confirms host/agent reachability only; it does not confirm the application process, listener or readiness.
- The production ECR repository exists and contains immutable release tags.
- The required Secrets Manager secret `metadusk/dii/production/provider-config` does not exist. No secret values were read.
- The approved delegated-production profile requires actual customer-owned OIDC, metadata API, distributed rate-limiter and dedicated signer configuration. Example values are not acceptable. The provider qualification runbook must pass against the selected immutable image before deployment.
- The dedicated DII tunnel is currently reported healthy with four active Cloudflare connections, but its remote ingress is still a catch-all HTTP 404 rule. A healthy connector is not a working DII origin.
- The shared gateway remains deployed with its DII and MTS service boundaries. No VPC Service target or MTS binding was changed during this checkpoint.

## Release disposition

**Not launched.** The remaining engineering and evidence work is now bounded to the selected delegated, database-free launch profile; first-party account lifecycle, TradeMate onboarding, MAS integration and MTS verification activation are not initial DII launch dependencies.

Before a controlled DII release can proceed:

1. Supply and validate the real customer-owned delegated OIDC, metadata API and distributed rate-limiter configuration through the approved secret mechanism; confirm signer URL/public-key agreement without exposing credentials.
2. Build and scan a new immutable image from the reviewed current-main release candidate, then record its exact source SHA, digest, SBOM and scan result.
3. Complete the approved live provider qualification against that digest.
4. Confirm the dedicated DII host runtime is ready on its private interface, then separately authorize deployment.
5. Activate the DII-only private tunnel origin and verify the DII VPC Service reaches that origin. Preserve the MTS VPC Service, Worker binding and runtime unchanged.
6. Complete the independent DII security assessment, provider/vendor assurance, privacy/legal review, operational ownership and recovery acceptance required by issue #182.
7. Obtain explicit written approval for the exact DII image/configuration deployment and a separate scoped authorization for route/customer traffic activation.

Email delivery through the Resend relay is optional for the initial delegated-OIDC profile; if enabled, the sender/domain, active relay configuration and controlled delivery must be qualified separately. The legacy State Authority binding is not an approved dependency of this initial profile and must not be used as a substitute for the selected customer-owned providers.

No production image was published, no container was started/replaced, no secret was created/read, no tunnel configuration or VPC Service was changed, no customer identity was processed, and no MTS resource was modified.


### Cloudflare deployed-configuration recheck — 2026-12-25

- The deployed `metadusk-identity` gateway still has the expected DII and MTS VPC service bindings. It also has a service binding to the legacy `metadusk-dii-state-authority`; the current owner-approved initial delegated profile does not depend on that authority. Do not use it as a substitute for the selected customer-owned providers or change it as part of this launch checkpoint.
- The dedicated signer Worker is deployed and its required secret bindings are present by name. No secret values were retrieved. Its signing-path qualification is separate from the complete delegated provider qualification.
- The active email relay has the Resend and Cloudflare Access secret bindings and an OIDC issuer variable, but the approved sender variable `DII_EMAIL_FROM` is absent from its current deployed settings. Email remains optional for the initial delegated-OIDC launch; if enabled, the relay needs a reviewed deployment with the approved verified-domain sender and a controlled test delivery.
- The gateway and email relay have persistent invocation logs/traces configured. Before any customer identity traffic, the independent privacy/security acceptance must verify event content, access controls and retention; the configuration inventory alone does not establish whether sensitive payload fields are emitted.
- The dedicated DII tunnel has four active connections, but its ingress configuration remains catch-all HTTP 404. Tunnel health is not origin readiness or proof that the DII VPC Service reaches the production application.
