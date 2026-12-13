# Shared-host separation execution record — 2026-12-13

## Scope and safety boundary

This record captures a live, read-only inventory of the former shared EC2 host in `eu-north-1`. It is an execution aid for separating Digital Identity Infrastructure (DII), Metadusk Trust Services (MTS) staging/qualification, and the TradeMate customer adapter.

No containers, networks, volumes, routes, security groups, tunnels, DNS records, or production workloads were changed during this inventory. No secret values or identity records were collected.

The host and its data must remain intact until all dependencies are migrated and independently verified. The local DII PostgreSQL backup remains on this host's EBS volume and is not an independent disaster-recovery copy.

## Current host and destination boundaries

- Shared legacy host: `i-0ecdbd413082e2c08`, private address `10.80.1.64`, VPC `vpc-07d8cf9f4f9a6ea1f`.
- DII destination foundation: separate VPC `vpc-0f70c1ea3d369e288` (`10.82.0.0/16`); two private subnets in `eu-north-1a` and `eu-north-1b`; temporary NAT bridge in a dedicated public subnet; no workload attached.
- MTS production remains in its own VPC `vpc-001e54d388e980760`. Do not move it into DII.
- TradeMate remains in its own VPC. Its RDS security group currently permits the shared host address and its VPC has a peering route to the legacy VPC. Do not remove either until the customer adapter dependency is retired or migrated.
- A temporary NAT Gateway was provisioned after explicit user approval; it is tagged for retirement after IPv6 cutover.

## Observed workload classification

### DII first-party staging / candidate

| Container | Observed state | Key dependency |
|---|---|---|
| `metadusk-dii-identity-launch-candidate` | healthy | `metadusk-dii-private`; read-only staging and identity-secret bind mounts |
| `metadusk-dii-identity-main-33bcd72` | healthy | `metadusk-dii-private`; read-only staging and identity-secret bind mounts |
| `metadusk-dii-email-egress-main-33bcd72` | healthy | attached to both `metadusk-dii-egress` and `metadusk-dii-private` |
| `metadusk-dii-postgres` | healthy | named volume `metadusk-dii-postgres-data`; identity data persists here |
| `metadusk-dii-mailpit` | healthy | DII staging support service |
| `metadusk-dii-identity-release-1fc46f5` | healthy | release candidate; inspect deployment provenance before retirement |
| `metadusk-dii-identity-release-b0aab80` | healthy | release candidate; inspect deployment provenance before retirement |
| `metadusk-dii-identity-preview-a99ad45f085a20470c1026708e0aecaafa737866` | healthy | preview build; inspect deployment provenance before retirement |

The identity candidate/main containers are not proven production workloads. Their current labels and names identify staging/candidate roles, but traffic routing still needs to be established before any removal.

### TradeMate customer adapter

| Container | Observed state | Dependency |
|---|---|---|
| `metadusk-dii-identity-customer` | unhealthy | Compose project `trademate-customer-pr180`; connected to DII private and DB-private networks |
| `metadusk-dii-db-egress` | unhealthy | same Compose project; connected to DB-egress and DB-private networks |

Both containers are tied to temporary deployment files under `/tmp/dii-identity-pr180`. The adapter's health check repeatedly returns a generic readiness failure; the DB egress proxy health check also repeatedly exits non-zero without a diagnostic message. Neither container publishes a host port. This does not prove that the TradeMate integration is unused. The existing TradeMate RDS SG rule and VPC peering must remain until the customer-side integration is confirmed migrated or retired.

The associated code change, PR #180 (RDS TLS hostname verification through the egress proxy), is merged to main as commit `5c5a0dd3eda8711ce2a2b3ca27239b8bc7b67223`. The presence of merged code does not establish that the current runtime is healthy or still required.

### MTS staging / qualification on the shared host

Observed containers include:

- `mts-persona-sandbox-api-candidate` — healthy, loopback-only host mapping `127.0.0.1:18088`.
- `mts-persona-sandbox-parser-candidate` — unhealthy; isolated network namespace; shares parser IPC volume with its API candidate.
- `mts-main-qualify-5c5` and `mts-main-parser-5c5` — qualification API/parser pair.
- `mts-staging-api` and `mts-staging-parser-sidecar` — older staging pair.
- `mts-staging-api-a99ad45f` and `mts-staging-parser-sidecar-a99ad45f` — preview pair.
- `mts-staging-api-release-b0aab80` and `mts-staging-parser-sidecar-release-b0aab80` — release pair.
- `mts-production-qualification` and `mts-parser-sidecar` — Debian 13 qualification pair on the shared host, not evidence of the separate MTS production VPC workload.

These are staging/qualification workloads, not a reason to move MTS production. Determine which test environments are still required before retiring them.

## Critical cross-service coupling discovered

1. The running connector `metadusk-identity-vpc-cloudflared` is attached to both:
   - DII network `metadusk-dii-private` (container address observed: `172.22.0.5`)
   - MTS qualification network `mts-parser-api-debian13-test` (container address observed: `172.21.0.3`)
2. The MTS qualification API is on `mts-parser-api-debian13-test` at `172.21.0.2`; its parser sidecar shares the parser IPC volume.
3. The connector therefore bridges DII and MTS qualification networks on the same host. Do not detach either network or stop the connector until the MTS tunnel/origin path is independently migrated and verified.
4. The DII email egress proxy is attached to both DII private and DII egress networks. Preserve both network paths during DII runtime migration.
5. The TradeMate adapter and DB proxy are isolated on dedicated customer/DB networks, but still reside on the shared host and depend on the old VPC path to TradeMate RDS.

## Deployment provenance gaps

- Several running containers have no Docker Compose project labels. Their deployment owner and source compose file must be recovered from deployment scripts and image provenance before retirement.
- The two DII first-party containers share image revision `33bcd72bed099d3b283d216f241a3b548ad14b08`, but are mounted from different checked-out source directories. Confirm which one is the intended active staging candidate.
- Multiple MTS generations coexist. Avoid treating container age or health alone as proof that a generation is disposable.
- Compose files and package manifests exist in both `/opt/metadusk-dii-staging` and `/opt/metadusk-dii-staging-federation-v2`, plus the temporary TradeMate PR workspace. The PR workspace should not be treated as durable deployment source.
- PR #229, the delegated-production runtime profile, remains open and unmerged. It does not authorize production deployment; real-provider qualification and release approval remain outstanding.

## Execution order

1. **DII runtime preparation:** prepare the delegated-production runtime for the new DII VPC without attaching production traffic. Keep the old database and first-party local persistence isolated from the delegated-only launch profile.
2. **DII egress path:** qualify the dedicated DII Cloudflare tunnel connector in the new DII VPC and validate its origin mapping before any DNS/Worker change.
3. **MTS tunnel separation:** establish and qualify a dedicated MTS connector path for the separate MTS production VPC. Do not repoint or detach the existing shared connector without explicit routing approval.
4. **TradeMate adapter resolution:** confirm whether TradeMate still calls the PR #180 adapter. If retained, move it to a customer-owned/approved runtime path and verify RDS connectivity; if retired, obtain customer-side evidence before removing the SG rule or peering.
5. **Staging/qualification retirement:** classify each MTS generation and DII release/preview container with its owner and test purpose. Retire only after owner/function confirmation and evidence preservation.
6. **Data protection:** obtain approval for an independent backup destination (snapshot or object storage) before deleting the legacy host or its EBS volume.
7. **Legacy VPC retirement:** only after DII, MTS staging/qualification, and TradeMate dependencies have been independently verified off the shared VPC; then remove peering and stale network resources in a controlled sequence.

## Explicitly prohibited until cutover evidence exists

- Terminating the legacy host or deleting its EBS volume.
- Removing the DII PostgreSQL volume or identity bind-mounted data.
- Stopping the shared Cloudflare connector or detaching its DII/MTS networks.
- Removing the TradeMate VPC peering or RDS security-group allowance.
- Changing production DNS, Cloudflare Worker routes, production secrets, or MTS production tunnel routing.
- Provisioning paid infrastructure or backup storage without approval.
- Merging PR #229 or deploying DII production runtime without approval.

## Inventory evidence

Collected through AWS Systems Manager Run Command on 2026-12-13. Commands inspected container status, image, ports, mounts, Docker networks, Compose labels, health-check results, listener sockets, and compose-file metadata. Secret values and environment-variable values were not requested or printed.

The inventory is a point-in-time snapshot. Re-run it immediately before each migration/cutover step.


## Dedicated DII VPC foundation verifier — 2026-12-13

Added a repeatable read-only AWS verifier:

- `apps/identity-core/deploy/production/verify-dii-vpc-foundation.py`
- `apps/identity-core/deploy/production/dii-vpc-foundation-2026-12-13.json`
- `apps/identity-core/deploy/production/README.md`

A live AWS API run in `eu-north-1` completed successfully against the configured VPC. It verified the active VPC address space, both private subnets and distinct AZs, disabled public IPv4 assignment, egress-only Internet Gateway, explicit private route tables, temporary IPv4 default routes through the NAT Gateway, absence of direct IGW/peering routes from private subnets, and the exact Cloudflare IPv6-only TCP/UDP 7844 base security-group rules.

The original foundation verification used only EC2 Describe operations. The temporary NAT bridge was provisioned separately after explicit user approval. No Secrets Manager values or identity data were inspected.

This qualifies only the network foundation. It does not create or qualify an EC2 runtime, connector, application, customer provider, IAM attachment, Cloudflare VPC Service, DNS route, or production release. No runtime has been attached to the new VPC, and no additional AWS cost has been incurred by this verification.


## Delegated DII runtime preparation — 2026-12-13

Added a database-free deployment definition for the new DII production VPC:

- `apps/identity-core/deploy/docker-compose.delegated-production.yml`
- `apps/identity-core/deploy/production/compose.env.example`
- `apps/identity-core/deploy/production/preflight-dii-delegated-production.sh`
- `apps/identity-core/deploy/ssm/Metadusk-DII-Install-Production-Tunnel-Token-Document.json`
- Updated `apps/identity-core/deploy/production/README.md`

The Compose definition contains only the DII identity API and its dedicated Cloudflare connector. It contains no PostgreSQL, Mailpit, MTS or TradeMate service; publishes no host ports; pins cloudflared to the digest observed on the existing connector host; assigns the DII API a fixed private Docker address `172.30.0.10:8788`; and forces the delegated-only profile with memory persistence and runtime migrations disabled.

The fixed SSM document reads only the existing DII production tunnel-token secret through the instance role and writes a root-only token file. It never prints the token and does not start or modify containers. The offline preflight verifies protected file permissions, immutable image references and local image availability, delegated provider settings, absence of database connection variables, and Compose validity. It starts no containers.

### Current blocker: no zero-cost bootstrap path in the new VPC

The new DII VPC now has a temporary NAT Gateway and Internet Gateway dedicated to DII. It also has no Systems Manager, Secrets Manager or image-registry VPC endpoints. The base security group permits only Cloudflare tunnel egress; a separate no-ingress temporary SG permits HTTPS-only IPv4 egress through NAT. Therefore a newly created EC2 instance can use the approved temporary path to:
- register/manage through SSM;
- retrieve the tunnel credential from Secrets Manager; or
- pull its application and connector images from a registry.

The image and token deployment assets are prepared. The NAT is available for bootstrap only after a dedicated DII host is approved and attached to the temporary egress SG. No EC2 instance, endpoint, image registry, tunnel route, Worker, DNS record or production workload was provisioned or changed.


## Provider egress gate discovered — 2026-12-13

Added `docs/operations/DII-PRODUCTION-NETWORK-EGRESS-REQUIREMENTS.md`.

The base live DII security group remains correctly restricted to Cloudflare tunnel TCP/UDP 7844. A separate temporary HTTPS-only IPv4 egress SG and NAT Gateway provide a short-lived bootstrap path for customer OIDC, metadata API, remote signer, Redis/Valkey, optional email API, SSM, Secrets Manager and the image registry. This temporary path is not the final design.

No provider endpoints or stable destination CIDRs have been qualified yet. The temporary SG allows outbound TCP 443 only and is not attached to any host. Do not attach it to MTS or TradeMate. Replace it with exact IPv6 endpoint rules after qualification, then remove the NAT Gateway, EIP, public subnet, Internet Gateway, private IPv4 default routes and temporary SG.


## DII provider qualification and deployment hardening — 2026-12-13

Added the production environment template `apps/identity-core/deploy/production/identity.env.example` using the provider modules defined by PR #229: customer OIDC, customer-hosted remote HTTP metadata, Cloudflare remote signing and Redis/Valkey distributed rate limiting. The template contains placeholders only and explicitly leaves all DII database URLs unset. It is not deployable until PR #229 is integrated, real customer endpoints are qualified and protected secrets are injected.

The production Compose stack now runs the identity API and dedicated cloudflared connector in the dedicated host network namespace. The API binds only to loopback `127.0.0.1:8788`; the connector forwards to that loopback origin using `--token-file`. The pinned cloudflared image was run offline on the old host and reports version 2026.12.0, which supports token-file mode. No existing container was restarted or changed by this check.

Added `npm run qualify:provider-egress` and unit tests. The read-only qualification resolves customer OIDC discovery endpoints, metadata API, signer and Redis to public IPv6 addresses, pins the OIDC discovery request to IPv6, checks exact issuer equality, rejects IPv4-only/private/special-use addresses, and emits candidate /128 TCP rules. It does not mutate AWS or Cloudflare. The current DII security group remains tunnel-only; no provider egress was opened.

The production preflight now checks exact delegated runtime settings, provider URL schemes, tenant-ID parity, TLS Redis, template placeholders, immutable image availability, protected file ownership/modes and absence of DII database URLs. CI was expanded to test the provider-egress qualifier, deployment template, Compose topology, shell syntax and YAML syntax.

PR #229 remains a separate open PR. Its exact-head CI checks were observed green, including identity-core tests, synthetic provider runtime, Worker bundle, release gate and SDK/service tests. It is not merged, and no PR was merged as part of this work.


## DII runtime bootstrap preparation

- Prepared EC2 launch template `lt-0af2760b000968cab`, version `1`, in `eu-north-1`. It references the current Amazon Linux 2023 x86_64 AMI, `t3.medium`, the dedicated DII runtime instance profile, private subnet `subnet-07c038b441fa7ae4b`, base Cloudflare-only SG plus the separate temporary HTTPS NAT SG, no public IPv4, one IPv6 address, IMDSv2 required, and an encrypted 30 GiB gp3 root volume.
- No user data is configured in the launch template. The instance profile is the dedicated `MetaduskDIIProductionInstanceProfile`; its role includes the scoped tunnel-token secret read and SSM core message-channel permissions without Parameter Store reads.
- Added `verify-dii-runtime-launch-template.py` and a synthetic unit-test suite covering public IPv4 rejection, IMDSv1 rejection, unencrypted root-volume rejection and user-data rejection.
- Added `bootstrap-dii-host.sh`: checks the AWS account identity, verifies/starts SSM Agent, installs Docker, configures bounded local Docker logs, and installs Docker Compose v2.40.3 only after SHA-256 verification. It does not pull application images, retrieve secrets or start containers.
- Live EC2 Describe verification passed for all launch-template settings. The DII VPC has zero EC2 instances; the launch template is prepared but has not been launched.
- Launching an EC2 instance and its EBS root volume remains a separate cost-bearing action requiring explicit approval. The temporary NAT Gateway continues to incur hourly and per-GB charges until retired after IPv6 cutover.
