# MTS production VPC migration — sequencing and readiness check (2026-12-12)

The owner explicitly directed that the existing MTS workload be moved into the already-provisioned MTS production VPC before DII candidate-VPC separation begins. This sequencing supersedes any plan to separate/relabel DII first.

Focused read-only inspection of `vpc-001e54d388e980760` (`10.81.0.0/16`) confirmed:

- The VPC is tagged `Environment=production`, `Workload=MTS`; two private subnets exist in eu-north-1a and eu-north-1b, each with no public IPv4 assignment.
- No EC2 instances, NAT gateways, internet gateway, or VPC endpoints currently exist in this VPC.
- Both private subnet route tables have only the VPC-local IPv4/IPv6 routes and an IPv6 egress-only internet gateway route.
- The dedicated `metadusk-mts-production-deny-by-default` security group (`sg-08cb9539138a80869`) has no ingress rules and only narrowly scoped IPv6 TCP/UDP 7844 Cloudflare Tunnel egress.
- No MTS ECR repository was found in the account's listed ECR repositories; the listed repositories are TradeMate-only. Do not use or repurpose them.
- An existing IAM instance profile named `MetaduskDIIandMTSProductionInstanceProfile` exists, but its attached role permissions and suitability have not been validated here. No policy or secret values were read.

**Migration consequence:** the existing VPC is a deliberately isolated production network foundation, not yet a deployable MTS runtime. Before moving the MTS API, the reviewed migration must provide a least-privilege way to provision/manage the host, retrieve the approved immutable MTS image, and establish its Cloudflare Tunnel connector path. The MTS service must remain database-free and verification execution disabled. Do not open inbound access, add broad internet egress, repurpose TradeMate ECR repositories, or modify the existing MTS deny-by-default group without a reviewed, minimal rule set.

**Required order:** (1) prepare the approved MTS image/artifact and private deployment path; (2) provision the MTS runtime in the existing two-AZ MTS production VPC with reviewed least-privilege access; (3) join the existing shared Cloudflare gateway architecture through an MTS-side tunnel connector and verify the origin; (4) only then remove MTS staging workload from the DII candidate VPC; (5) after DII staging and shared tunnel dependencies are also separated, convert the candidate VPC for DII. Preserve the existing MTS production VPC and TradeMate resources.

No MTS production instance, endpoint, repository, route, security-group rule, tunnel, Worker binding, secret, or workload was created or changed during this inspection.
---

# DII VPC conversion — authorized isolation follow-up (2026-12-12)

The owner authorized converting the existing 10.80.0.0/16 candidate VPC for DII, conditional on not affecting TradeMate. The first isolation step has now been applied and verified on the DII side only:

- Removed the DII candidate route-table entry for TradeMate CIDR 172.31.0.0/16 from route table `rtb-01a9f024579c3c363`.
- Revoked DII security-group egress rule `sgr-0ccbf6b165a28efb4` (TCP 5432 to 172.31.0.0/16) from `sg-0cd149c7d254fdb7f`.
- Verified the DII route table retains only its local route and existing internet-gateway default route; the DII security group retains its Cloudflare Tunnel 7844 and HTTPS 443 egress, with no TradeMate database egress.
- The TradeMate VPC route table, TradeMate RDS security group, TradeMate EC2/security groups, peering object and `trademate-db` were not modified. The peering object remains active; TradeMate's existing route and RDS ingress rule remain unchanged. RDS was still `available` at verification.

This removes the DII-originated network path to TradeMate without changing TradeMate resources. It may intentionally interrupt the former DII-to-TradeMate customer adapter path; TradeMate onboarding is post-launch and is not a DII/MTS launch prerequisite.

**Conversion is not complete.** Do not relabel the VPC or host as production yet: the VPC still contains DII and MTS staging containers and the shared Cloudflare tunnel connector; its default internet-gateway route also remains. A tag-only rename would falsely represent a staging/shared environment as production. The next reviewed change must separate staging workloads from the DII production runtime, harden the VPC and confirm the DII origin address/port before updating the existing Cloudflare service directory. Preserve the dedicated MTS production VPC unchanged. No TradeMate-side cleanup or peering deletion is authorized.

---

# DII and MTS Launch Readiness Evidence — 2026-12-12

## 2026-12-12 — exact Cloudflare VPC origin and AWS connector reconciliation

A second read-only inspection resolved the Cloudflare service-directory mapping and inspected the Docker networks on the AWS host. No secret values were read and no infrastructure or runtime configuration was changed.

- The live Cloudflare service directory resolves `DII_BACKEND` to `metadusk-dii-identity-api`, HTTP port `8788`, target `172.22.0.10`; it resolves `MTS_BACKEND` to `metadusk-mts-verification-api`, HTTP port `8080`, target `172.21.0.5`. Both service records reference Cloudflare Tunnel `2223bd35-8b99-424b-961b-7c1e32d46ffb`.
- The connector container `metadusk-identity-vpc-cloudflared` is running on EC2 `i-0ecdbd413082e2c08` in the non-production VPC `vpc-07d8cf9f4f9a6ea1f` (10.80.0.0/16). It is attached to Docker networks `metadusk-dii-private` and `mts-parser-api-debian13-test`. The EC2 host is SSM Online, but its VPC and subnet are explicitly tagged non-production.
- The MTS service target `172.21.0.5:8080` maps to running container `mts-staging-api-release-b0aab80`, using image `metadusk-verification:staging-5c5a0dd`. It is not the isolated `mts-production-qualification` container (172.21.0.2), and it is not a production MTS runtime.
- The DII service target `172.22.0.10:8788` is not assigned to any container currently attached to `metadusk-dii-private`. That network instead contains staging DII containers, including `metadusk-dii-identity-main-33bcd72` (172.22.0.11) and `metadusk-dii-identity-launch-candidate` (172.22.0.12), both using `metadusk-identity-first-party:staging-main-33bcd72`. The configured DII target is therefore stale/unmatched on the inspected host.
- The dedicated `metadusk-mts-production-vpc` (10.81.0.0/16) still has no EC2 workload. The Cloudflare tunnel connector and both service targets are not connected to that production VPC.
- This confirms the existing Worker bindings are wired to a shared tunnel on a non-production host, with MTS pointing at a staging API and DII pointing at an unmatched address. The current public gateway must not be described as connected to production DII or MTS origins.
- No route, service binding, tunnel, DNS, Worker, AWS resource, container, secret, or production runtime setting was changed. Do not repair these targets by editing the live service directory or moving containers as an unreviewed operation. Corrective deployment must use a reviewed release/infrastructure change, the existing approved architecture, and explicit change authorization.

**Disposition:** DII and MTS production launch remain blocked by origin/runtime placement. The next work is to design and review the exact origin correction using existing approved resources and the shared gateway; do not create another environment or enable MTS verification.


## 2026-12-12 — superseding close-out update

- Current `main`: `dbe241713fe7ef6db5669cfdc328f6d51b40e99a`.
- Post-merge Verification Platform CI: [run 48999817526](https://github.com/Iamgetty/metadusk-identity/actions/runs/48999817526), completed success, 12/12 jobs.
- PRs #218–#222 are merged. PR #222 removes the temporary Resend test-recipient restriction; DII ES384 assertion validation, the `email_verification`/`password_reset` purpose allowlist, bounded payload validation and idempotency remain enforced.
- Owner-provided Resend dashboard evidence shows the sending domain as **Verified** and Resend Forge as **Ready**. Cloudflare deployment of `metadusk-dii-email-relay` is confirmed at 100% traffic with existing bindings preserved. No end-to-end real mailbox delivery test is recorded here.
- The project owner’s DII production-release authorization was already recorded on 2026-12-04 in [the controlled production release record](../operations/CONTROLLED-PRODUCTION-RELEASE.md). Do not describe owner authorization as still missing. DII remains technically gated: the live AWS host is not a valid production runtime and exact production configuration/qualification is incomplete. MTS is a separate service and still requires its own written production acceptance and activation authorization; verification remains disabled.
- Live read-only AWS inspection in eu-north-1 found EC2 host `i-0ecdbd413082e2c08` tagged `Environment=production`, but placed in `metadusk-mts-nonprod-vpc` and its non-production subnet, attached to `metadusk-mts-nonprod-egress-https`. EC2 instance/system status checks pass and SSM reports Online.
- The host's running DII container is image `metadusk-identity-first-party:staging-main-33bcd72`; its environment includes staging SMTP and staging signing-key file selectors. The host also runs local staging PostgreSQL and Mailpit. The DII production runtime is therefore not configured, despite the EC2 tag.
- The host's MTS container is a production-image qualification container, not a production MTS API deployment. The separate `metadusk-mts-production-vpc` has two private subnets and a deny-by-default security group, but currently has zero EC2 instances. No MTS production host or live verification service is deployed there.
- AWS inventory shows the only RDS instance in this region is `trademate-db`; it is not a DII database and must not be repurposed. The DII remote-signer secret discovered is staging-scoped; no production DII signer secret/configuration was identified. No secret values were read.
- The Resend domain is verified and the email relay Worker is deployed at 100% traffic, but the running DII host still uses Mailpit/staging email configuration. This is not yet an end-to-end DII production email path.
- Live Cloudflare diagram inspection confirms the shared `metadusk-identity` Worker is deployed at 100% traffic with separate `DII_BACKEND` and `MTS_BACKEND` VPC service bindings. The binding IDs are visible, but the diagram does not reveal the AWS target behind `MTS_BACKEND`; do not infer production VPC connectivity from the binding's existence. Worker logs and traces are disabled in the inspected settings, so runtime observability evidence is also outstanding.
- No AWS, Cloudflare, database, secret, route or production runtime configuration was changed during this inspection.
- Persona sandbox integration is complete; Smile ID is excluded; TradeMate customer onboarding/infrastructure is post-launch.
- The DII owner production-release authorization is already granted (2026-12-04); outstanding DII items are technical runtime configuration/qualification, independent security assessment, privacy/legal acceptance, operations/recovery acceptance and exact-artifact release entry criteria. MTS requires its own separate written production acceptance and route-activation authorization; verification remains disabled until those gates are satisfied.
- This addendum supersedes older PR, main-SHA and email-relay deployment rows below where they conflict. Historical records remain for provenance.


**Status:** Read-only engineering and deployment reconciliation. This document is not production approval, a security assessment, or authorization to deploy or activate routes.

## 1. Scope and authoritative decisions

The initial launch scope is **Metadusk Identity (DII) and Metadusk Trust Services (MTS)**.

- Persona sandbox integration is complete (user-confirmed). It is not a pending integration task.
- Smile ID is outside the current launch scope. No Smile ID country, credential, sandbox or partner-approval task is included here.
- TradeMate onboarding and its customer-specific infrastructure are post-launch. TradeMate is intended to become the first customer after DII/MTS launch; it is not a launch prerequisite.
- The dedicated Cloudflare DII signer Worker is already configured. Do not repeat key provisioning.
- DII and MTS retain separate service and data boundaries behind the existing shared non-production Cloudflare entry point.
- MTS remains transient and database-free. DII supports database-free delegated operation; the current first-party Metadusk authority profile still requires PostgreSQL.

## 2. Repository baseline and CI

- Repository: `Iamgetty/metadusk-identity`
- `main`: `5335423811f296b81fc1cb4231e227623a027849`
- Verification Platform CI run `48981745927`: **12/12 jobs passed**, including Identity Core tests, MTS production-image isolated runtime qualification, both SDK typechecks, container/Compose validation, x86_64/aarch64 parser seccomp checks, secret/dependency/SBOM checks, and the production-release-gate job.
- The successful release-gate job confirms the release remains gated; it does not approve production.

### Open pull requests

| PR | Current state | Exact head | Evidence / disposition |
|---|---|---|---|
| [#218 — Coordinate bounded MTS shutdown](https://github.com/Iamgetty/metadusk-identity/pull/218) | Draft, open, unmerged | `e9780e68deee6493aabafd98fe4988534c657186` | Verification Platform CI `48985688436`, signer configuration `48985688538`, and staging smoke `48985688439` all passed. The only recorded approval is on older commit `1849b09f468b52666de2c3978d8f6709d0d5d5fe`; exact-head independent approval is still required. |
| [#187 — Privacy publication draft](https://github.com/Iamgetty/metadusk-identity/pull/187) | Draft, open, unmerged | `f1f07fbe25174ba80254e6235f1b39195be92bed` | Contains only legal/privacy publication drafts and factsheets. CI run `48833312853` passed; recorded review is dismissed. It remains intentionally untouched and must not be published as approved legal material. |

Open launch issues remain [#182](https://github.com/Iamgetty/metadusk-identity/issues/182) (external assurance and production acceptance) and [#77](https://github.com/Iamgetty/metadusk-identity/issues/77) (architecture/release reconciliation).

## 3. Route and service-boundary trace

### Shared Cloudflare gateway

The deployed `metadusk-identity` Worker is active on its workers.dev hostname and has two distinct VPC service bindings:

- `DII_BACKEND`
- `MTS_BACKEND`

The gateway source and deployed bundle use fixed private backend origins. Paths outside `/mts/` are routed to DII. Paths below `/mts/` are routed to MTS after stripping the `/mts` prefix. There is no cross-service fallback.

The gateway removes hop-by-hop and untrusted forwarded headers, removes DII cookies before sending an MTS request, removes MTS `Set-Cookie` responses, preserves bearer authorization, disables caching, rewrites backend redirects to the public hostname, and exposes separate edge and aggregate readiness behavior. Aggregate `/health/ready` requires both backend readiness endpoints; `/mts/health/ready` is MTS runtime readiness, not permission to execute live verification.

### DII HTTP route families present in source

The DII HTTP server registers routes for:

- liveness and dependency readiness;
- identity registration and current identity;
- session creation, MFA challenge/verification, current-session and session revocation/listing;
- account recovery, password change/reset, email verification and account deletion lifecycle;
- MFA enrollment, confirmation, disablement and recovery;
- application and organisation registries, memberships and service identities;
- authorization catalogue and decisions;
- OAuth 2.0 authorization, consent, token, revocation, introspection and userinfo;
- OIDC discovery, JWKS, authorization/callback and federation resources/revocation;
- the AWS workload OIDC issuer, token and JWKS routes used by the email relay.

### MTS HTTP route families present in source

The MTS server registers:

- liveness, readiness, parser readiness and separate verification readiness;
- product catalogue, product capabilities and product-version reads;
- verification submission by product;
- verification status reads;
- the configured provider callback handling path.

The MTS SDK's `/mts/...` paths align with the shared gateway prefix. The DII SDK currently exposes a smaller convenience surface (identity, applications, organisations and authorization decisions); that is SDK scope, not evidence that the other HTTP routes are absent.

**Route conclusion:** source-level route registration, gateway dispatch and SDK paths are internally consistent. Main CI is green. This does **not** prove that the private AWS backends are reachable or healthy at runtime.

## 4. Cloudflare inventory — all six account Workers

All six Workers were inventoried through their diagrams, settings, deployments and active version metadata. No secret values were retrieved.

| Worker | Active version / traffic | Bindings or role | Finding |
|---|---|---|---|
| `metadusk-identity` | v18, 100%; deployed 2026-12-08 | `DII_BACKEND`, `MTS_BACKEND` VPC services | Shared DII/MTS gateway. Active version annotation records that signing is isolated on the dedicated signer Worker. |
| `metadusk-dii-signer` | v2, 100%; deployed 2026-12-08 | Secret bindings: `MDI_SIGNING_KEYS_JSON`, `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`, `MDI_SIGNER_SHARED_SECRET` | Dedicated Ed25519 signer is configured and active. Secret values were not read. |
| `metadusk-dii-email-relay` | v15, 100%; active since 2026-12-04 | Active v15 has Access client secrets and Resend key, but no `DII_OIDC_ISSUER` binding | **Deployment drift:** v16 was uploaded 2026-12-09 with the shared Metadusk OIDC issuer binding but is not deployed. The active v15 predates that alignment. |
| `persona-inspector` | v3, 100%; deployed 2026-11-28 | `PERSONA_API_KEY` secret | Inventoried only. Persona sandbox completion remains accepted as user-confirmed; no re-integration work was started. |
| `trademate` | v10, 100%; deployed 2026-11-29 | `ASSETS`, `TRADEMATE_API_ORIGIN` | Separate TradeMate frontend Worker; not a DII/MTS launch dependency. |
| `trademate-staging` | v137, 100%; deployed 2026-12-11 | `ASSETS`, `TRADEMATE_API_ORIGIN` | Separate TradeMate staging Worker; post-launch customer work, not a DII/MTS launch dependency. |

Cloudflare returned no observability settings for these Workers in the inspected settings records. Do not assume request logs or traces are available. The current shared Identity entry point is the workers.dev hostname; a production custom domain was not verified in this audit.

### Email relay deployment mismatch

The active email relay is v15. Its active version metadata has no `DII_OIDC_ISSUER` binding. Version 16 is present as an uploaded version and is annotated “Align DII email relay with metadusk-identity main”; it carries `DII_OIDC_ISSUER=https://metadusk-identity.metadusk.workers.dev/aws-email-oidc`, but receives no traffic.

The current repository relay source and uploaded v16 still hardcode the Resend test sender `onboarding@resend.dev` and restrict delivery to `delivered@resend.dev`. Therefore this is **not a production transactional-email path**. Do not deploy v16 as a production fix without replacing the test-only sender/recipient behavior and approving the intended email provider/domain.

### Signer connection boundary

The dedicated signer Worker is active with the required secret binding names. The shared gateway v18 has only the DII/MTS VPC service bindings; its former signer secret bindings were removed intentionally. DII's remote signer provider expects `IDENTITY_SIGNER_URL`, `IDENTITY_SIGNER_SHARED_SECRET` and `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`. The DII runtime's actual URL and same-secret mapping to the signer's `MDI_SIGNER_SHARED_SECRET` could not be verified because AWS runtime configuration was inaccessible. Do not route DII signing through the shared gateway; the dedicated signer Worker is the configured signer endpoint.

## 5. Runtime and production gates

### AWS access limitation

AWS STS identity lookup succeeded, but the connected role's read-only resource inventory calls were denied by an AWS Organizations service-control policy. EC2, Lambda, ECS, RDS, API Gateway, Secrets Manager and CloudFormation runtime inventory could not be completed.

Consequently this audit does not claim live AWS backend health, current host/container state, VPC tunnel origin health, database readiness, runtime environment correctness, email relay URL correctness, or DII signer URL/secret correctness. No AWS secret values were retrieved.

No successful live HTTP health probe was established for the private DII/MTS backends. Cloudflare bindings and passing CI are not substitutes for runtime health evidence.

### DII

- The source has an explicit production startup guard: the current Identity Core entrypoint refuses to start when `NODE_ENV=production`. Do not bypass it.
- The first-party `IDENTITY_AUTHORITY=metadusk` profile currently requires PostgreSQL, email delivery, a managed signing-key provider and a distributed account-security rate limiter. This does not make a database mandatory for the separate delegated/database-free DII mode.
- The live first-party provider configuration and readiness checks were not verified because AWS access was denied.
- Production startup remains blocked pending approved release controls and external acceptance.

### MTS

- MTS remains database-free and transient.
- The production entrypoint forces production policy. Under the current no-persistence release gate, verification execution remains disabled and verification readiness must not be represented as ready.
- Liveness, readiness, parser readiness and catalogue routes are implemented separately from verification readiness.
- Persona sandbox integration is complete, but that does not itself authorize production verification, country/product activation or external evidence processing.

## 6. Current disposition

| Area | Evidence status | Disposition |
|---|---|---|
| DII and MTS route registration | Source and CI verified | Internally consistent; live backend connectivity unverified |
| Shared Cloudflare gateway | Active v18 and both VPC bindings verified | Configuration present; AWS origin health unverified |
| Dedicated DII signer | Active v2 and secret binding names verified | Configured; DII runtime target/secret mapping still unverified |
| DII email relay | Active v15; newer v16 uploaded only | Not production-ready; stale deployment and test-only delivery |
| DII production startup | Explicit fail-closed guard present | Not launchable in production until approved release gate is resolved |
| MTS catalogue/readiness | Source routes and CI verified | Live backend health unverified |
| MTS verification execution | Production no-persistence guard present | Disabled by design; separate activation decision required |
| Persona sandbox | User-confirmed complete | Closed; do not repeat |
| Smile ID | Out of scope | Not a blocker |
| TradeMate | Post-launch | Not a blocker |
| AWS runtime inventory | Denied by SCP | Unverified; requires authorized read access |
| PR #218 | Exact-head CI green; approval stale | Fresh independent approval required |
| PR #187 | Legal drafts only; CI green; review dismissed | Keep draft until facts and counsel review are complete |

## 7. Required next actions — no automatic deployment

1. Select and approve a production-capable DII email provider and verified sender domain. Replace the relay's test-only recipient/sender restrictions; then review and deploy the correct Worker version through the normal release process.
2. Obtain authorized AWS read access and verify the exact DII/MTS runtime, VPC service origins, readiness, environment and database/provider state.
3. Verify the DII remote signer module points to `https://metadusk-dii-signer.metadusk.workers.dev`, with matching public-key configuration and shared-secret values, without exposing those values.
4. Verify the DII email relay URL and workload OIDC issuer against the active relay version after its production-safe implementation is approved.
5. Resolve the DII production startup gate only through a reviewed release change after required assurance and operational acceptance.
6. Keep MTS verification execution disabled until its separate provider, country/product, privacy/legal and production acceptance is explicitly approved.
7. Obtain fresh independent approval on PR #218's exact head. Keep PR #187 as a legal-review draft.

No Worker deployment, AWS change, secret read, provider activation, production route activation, PR merge or production data access was performed during this audit.
