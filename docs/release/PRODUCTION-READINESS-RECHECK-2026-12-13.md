# Production Readiness Recheck — 2026-12-13

**Status:** Read-only production-readiness evidence. This record is not production approval and does not authorize deployment, route changes, provider activation, PR merge, DNS changes, security-group changes or live identity processing.

## 1. Launch scope — unchanged

- Initial launch remains DII and MTS.
- Persona sandbox integration is complete. Do not repeat it.
- Smile ID is out of scope.
- TradeMate onboarding, adapters, credentials and customer infrastructure are post-launch.
- DII's initial profile remains delegated and database-free. A database is optional and customer-owned; MIS is optional only after MIS launches.
- MTS remains stateless/database-free. Verification execution remains a separate activation decision.
- Resend remains the DII email provider through the Cloudflare relay. No AWS SES dependency.
- The dedicated DII signer Worker is already configured.

## 2. Repository and candidate evidence

- Repository: `Iamgetty/Metadusk-Identification-and-Verification-Center`.
- PR #218 (bounded MTS shutdown) is merged.
- PR #229 remains open and unmerged at `0b205743c0475073f759c878b418376609fbbd51`.
- Exact-head Verification Platform CI run `49118621566`: 12/12 jobs passed, including identity tests, service tests, container/Compose validation, MTS isolated runtime qualification, x86_64/aarch64 seccomp checks, SDK/CLI checks, secret/dependency/SBOM checks and the release-gate check.
- Staging runtime smoke run `49118621552`: 2/2 jobs passed (first-party PostgreSQL integration and synthetic provider/runtime HTTP smoke).
- Dedicated signer Worker bundle validation run `49118621595`: passed without deployment.
- PR #229 has no submitted independent review or inline review thread in the current GitHub review inventory. CI success is not review, merge or production authorization.
- The PR description and older launch evidence still contain stale dated claims. Use this recheck for the December 13 infrastructure observations; do not resurrect completed provider integration work as a new task.

## 3. Cloudflare — live configuration observed

### Gateway

- `metadusk-identity` Worker version 18 is active at 100% on `metadusk-identity.metadusk.workers.dev`.
- Its active bindings are `DII_BACKEND` and `MTS_BACKEND` VPC services.
- The inspected Worker diagram returned no custom-domain relationship; the workers.dev hostname is the confirmed public entry point in this inventory.
- Worker settings report invocation logs and traces enabled with persistence enabled, while the top-level `observability.enabled` flag is false. Treat the effective log/trace retention and sensitive-data exposure as a privacy/security acceptance item; do not assume observability is off.

### Signer and email relay

- `metadusk-dii-signer` version 2 is active at 100%. The expected public-key and signer secret binding names are present. Secret values were not read.
- `metadusk-dii-email-relay` version 18 is active at 100%. Its current bindings include `DII_OIDC_ISSUER`, `RESEND_API_KEY`, and the Cloudflare Access client credentials.
- **The active email relay did not expose a `DII_EMAIL_FROM` binding** in its current Worker settings. The candidate source expects an explicit sender variable. The sender domain's verification and end-to-end delivery were not demonstrated in this read-only check. Do not mark DII transactional email production-ready yet.

### Tunnels and origin mapping

- `metadusk-identity-vpc` is healthy. Cloudflare reports four active connections from the legacy shared host's IPv4 address and four from the new MTS production host's IPv6 address.
- Its inspected ingress configuration contains the two legacy OIDC hostnames under `trademate.cfd`; it does not show a dedicated MTS production hostname.
- `metadusk-dii-production-vpc` exists but is inactive, has zero connections and has no ingress rules.
- The gateway's DII/MTS VPC service binding names are confirmed, but the live target mapping from each binding to the new production origins was not independently exposed by the available Cloudflare inventory. Do not infer end-to-end production routing from the presence of bindings alone.
- The new MTS host's cloudflared preflight logged failed TCP/UDP port 7844 and Cloudflare API 443 probes. Cloudflare nevertheless reports four active tunnel connections from that host. Preserve this as a transport warning requiring a successful end-to-end route test, not as proof that the tunnel is disconnected.

## 4. AWS — live runtime observations

All checks below were read-only. SSM was used only for service status, local health requests and filesystem/runtime inspection. No application deployment or infrastructure mutation was performed.

### DII production host

- A dedicated DII EC2 instance is running, instance/system status checks are `ok`, and SSM reports it online.
- Docker and containerd are running, but `docker ps` returned no application containers.
- No DII systemd service, cloudflared service or application listener was present; only SSH and local containerd listeners were observed.
- Its instance tags still include the purpose text “DII delegated production runtime launch template; not launched”, despite the instance being launched. The instance also has a temporary HTTPS NAT egress security group attached; no inbound security-group rules were present.
- Its root EBS volume is encrypted. EC2 detailed monitoring is disabled.
- **Disposition: DII is not deployed to its dedicated production host and is not production-serving.** The inactive DII production tunnel reinforces that this origin is not connected.

### MTS production host

- A dedicated MTS EC2 instance is running, instance/system status checks are `ok`, and SSM reports it online.
- The MTS API and parser containers are running from the same immutable-looking image reference; the API container reports Docker health `healthy`.
- Direct local checks against the MTS API returned:
  - `/health/live`: HTTP 200.
  - `/health/ready`: HTTP 200; product catalogue and parser isolation are `ok`; verification runtime is `disabled`.
  - `/health/parser-ready`: HTTP 200.
  - `/health/verification-ready`: HTTP 503 with `releasePolicy=blocked_no_persistence` and zero approved live routes.
- This is consistent with the deliberate separation between MTS platform readiness and permission to execute live verification. Do not enable verification as part of this recheck.
- The cloudflared service is running and Cloudflare reports four active connections from the host, but its startup preflight emitted the transport warnings recorded above.
- The root EBS volume is encrypted and EC2 detailed monitoring is enabled. No DII/MTS CloudWatch log group or alarm was returned; the only log group in the region was the unrelated TradeMate RDS PostgreSQL group.
- **Disposition: MTS production host and platform runtime are provisioned and locally healthy; end-to-end gateway-to-origin routing and live verification remain separate gates.**

### Legacy shared host and artifacts

- The older shared DII/MTS host remains running and is connected to `metadusk-identity-vpc`. Its Docker inventory includes staging, preview, qualification, Persona sandbox, customer-specific test, local PostgreSQL and Mailpit containers; some containers report unhealthy.
- That EC2 instance is tagged `Environment=production` despite hosting this mixed non-production/test inventory. Confirm it is not used as the production DII/MTS origin and reconcile the environment classification before accepting production isolation.
- The AWS account's two ECR repositories are TradeMate repositories; no DII/MTS ECR repository or image was returned. MTS's running local image tag includes commit `53aec2321eaa17d9c0c5831ceef5574c3e668c2a`, which resolves to the repository commit that updates the MTS production artifact release template. The local image ID is `sha256:44c4bd9fd8cfc50a2868880a59d51c681467cb58ca4871dcc33c25de114ca9f7`, but it has no registry repo digest or OCI labels. The source commit is therefore identifiable, but a signed build/provenance attestation tying this exact image digest to that source and its SBOM was not verified in this pass.
- The TradeMate RDS database is available but is not a DII/MTS launch dependency. No DII/MTS database requirement is introduced by this observation.

## 5. Current production-readiness disposition

| Area | Current evidence | Disposition |
|---|---|---|
| Code candidate | PR #229 exact-head CI 12/12; staging smoke 2/2; signer bundle validation passed | Technically green; independent review and merge authorization still required |
| DII production runtime | Host online but no DII app/container/service/listener; DII tunnel inactive | **Not deployed / not production-ready** |
| MTS production runtime | API and parser running; liveness, readiness and parser readiness pass | Host/runtime provisioned; external route and artifact provenance still need evidence |
| MTS live verification | Verification readiness returns 503 by no-persistence policy | Disabled by design; separate activation decision |
| Gateway routing | Worker VPC bindings exist; exact live origin mapping not independently confirmed | End-to-end DII/MTS route proof outstanding |
| DII signer | Dedicated Worker v2 active with required binding names | Worker configured; DII runtime connection cannot be verified until DII is deployed |
| DII email | Relay v18 active with issuer and Resend key; no `DII_EMAIL_FROM` binding observed | Sender configuration and end-to-end delivery remain unqualified |
| Cloudflare transport | MTS host has active tunnel connections; preflight also logged port 7844/API 443 failures | Confirm actual routed request path and stable transport |
| Monitoring and alerting | MTS EC2 detailed monitoring enabled; DII disabled; no DII/MTS CloudWatch log group or alarm found | Establish service-level logs, metrics, alert thresholds and ownership before production traffic |\n| Privacy observability | Gateway invocation logs and traces are configured to persist | Review what is captured, retention and access before production identity traffic |
| Environment separation | Legacy shared host has production tag but mixed staging/test services | Confirm production gateway does not target it; reconcile classification |
| Release provenance | MTS local image is running; no DII/MTS ECR repository found | Verify immutable artifact digest, source SHA, SBOM and deployment record |
| External security/legal/operational acceptance | Not re-evaluated in this infrastructure pass | Carry forward only current approved evidence; do not infer completion or reopen completed provider work |

## 6. Next execution order

1. Verify and record the actual Cloudflare VPC-service target for `DII_BACKEND` and `MTS_BACKEND`; prove a request reaches the intended new production host for each service.
2. Finish the DII production host rollout through the already-reviewed delegated database-free release path, including its tunnel/origin connection, only after the release controls and required authorization are satisfied. No deployment is authorized by this document.
3. Correct the active email relay sender configuration through the approved release path and independently test a real controlled delivery to an approved test mailbox.
4. Resolve the legacy shared-host environment classification and prove it is not receiving production identity or verification traffic.
5. Verify the MTS artifact's immutable provenance and stable Cloudflare transport. Keep `/health/verification-ready` blocked until the separate MTS activation decision.
6. Reconcile PR #229's stale description and dated evidence references, obtain independent exact-head review, and retain the release gate until explicit production approval.

No production deployment, PR merge, Worker deployment, DNS/tunnel change, security-group change, secret retrieval, provider activation or live identity-data processing was performed for this recheck.

## 7. Superseding launch check — 2026-12-13 18:51 UTC

This section supersedes earlier repository, ECR, provider-secret, DII-host and tunnel observations above where they differ.

- PR #229 now points to merge commit `8c56947a428741af83c4f8e92ebf6eb7f33d03a`, with `main` as its second parent. It is **0 commits behind main** and GitHub reports it mergeable. It remains open and unmerged.
- No GitHub Actions workflow runs or check-runs were returned for this exact head. Do not treat the earlier CI runs on a different SHA as current-head evidence. The inline review inventory contains no threads; independent exact-head approval is still not established.
- AWS ECR repository `metadusk/dii-production` now exists with immutable tags and scan-on-push enabled, but it contains **zero images**.
- AWS Secrets Manager has no `metadusk/dii/production/provider-config` secret. No secret values were read.
- The dedicated DII EC2 instance is running and SSM-online. A read-only SSM check found no Docker containers, no active `metadusk-dii`, `cloudflared-dii` or `cloudflared` service, no listener on port 8788, and local readiness returned HTTP 000.
- Cloudflare reports dedicated tunnel `metadusk-dii-production-vpc` as **inactive**, with zero connections. Its remote ingress remains catch-all HTTP 404 and WARP routing is disabled.
- The existing shared gateway, dedicated signer and email-relay Workers are deployed. No Worker, hostname, VPC binding, DNS, MTS or production infrastructure was changed during this check.

### Launch disposition

**Not launched.** The release cannot pass its own fail-closed gates without (1) a reviewed production image digest in ECR, (2) real customer-owned OIDC, metadata API and distributed rate-limiter configuration in the approved Secrets Manager secret, (3) successful provider qualification, (4) DII runtime readiness on port 8788, (5) activation and verification of the dedicated DII tunnel and DII-only VPC route, and (6) exact-head CI and independent release review. No placeholder values may be substituted. MTS remains untouched and its live verification remains disabled.
