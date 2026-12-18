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
