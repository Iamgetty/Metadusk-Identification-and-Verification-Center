# Production readiness recheck — 2026-12-14

**Result: DII production launch remains blocked.** This is a read-only infrastructure and release-candidate checkpoint. It does not authorize merge, image publication, deployment, tunnel activation, route changes, provider activation or live identity processing.

## Exact release-candidate evidence

- PR #229 is open, unmerged and mergeable at head `7ed94b6f92d402b9633e6df4dc2af873882dc4a0`.
- All six required GitHub Actions workflows completed successfully for that exact head: Verification Platform CI, Identity GitHub-hosted staging runtime smoke, DII provider/VPC qualification, DII production provider configuration validation, DII signer Worker configuration validation and DII production image publisher qualification.
- The PR has no unresolved review threads. The only recorded submitted review is an approval by the project owner dated 2026-12-13; fresh independent approval against the current exact head is still required.
- Green CI is source validation, not proof of production artifact publication, deployment, customer-provider readiness or release authorization.

## AWS read-only inventory

Account `661406600284`, region `eu-north-1`:

- Dedicated DII EC2 instance `i-0886162025ac685f4` is in `running` state in VPC `vpc-0f70c1ea3d369e288` (private IP `10.82.7.98`). Its instance profile is `MetaduskDIIProductionInstanceProfile`, containing `MetaduskDIIProductionRuntimeRole`.
- The runtime role has three inline policies: `DIIProductionEcrPullOnly`, `DIIProductionSecretsOnly` and `DIIProductionSsmCoreWithoutParameterReads`. It has no attached managed policies.
- ECR repository `metadusk/dii-production` exists with immutable tags and scan-on-push, but `ListImages` returned zero images.
- Secrets Manager does not contain `metadusk/dii/production/provider-config` (`ResourceNotFoundException`).
- The older combined DII/MTS EC2 instance `i-0ecdbd413082e2c08` is still running in VPC `vpc-07d8cf9f4f9a6ea1f`. Do not modify or replace it as part of this recheck.
- The separate MTS production EC2 instance `i-04fdfcc376e4303a6` is also in `running` state in VPC `vpc-001e54d388e980760`; no MTS change is authorized.
- AWS denied `ec2:DescribeInstanceStatus` under an Organizations service control policy. Therefore this check confirms EC2 instance lifecycle state only; it does not claim EC2 system/instance status checks passed.

## Cloudflare read-only inventory

- The existing `metadusk-identity` Worker is deployed at `https://metadusk-identity.metadusk.workers.dev`; the current deployment has 100% traffic on its active version.
- Its existing `DII_BACKEND` and `MTS_BACKEND` service bindings remain present. Preserve both bindings and the shared hostname.
- Dedicated tunnel `metadusk-dii-production-vpc` (`47b5d02d-9106-4357-b6d2-5978cc84a4bb`) reports `inactive` and has zero active connections.
- No Cloudflare Worker, tunnel, hostname, DNS, route or binding was changed.

## Launch gate status

| Gate | Current status | Evidence still required |
|---|---|---|
| Release candidate acceptance | Blocked | Fresh independent approval on exact head; complete final diff/security/licensing review; reconcile PR stack and final main SHA |
| Provider integration/qualification | Closed by owner confirmation | Reopen only on concrete regression or missing acceptance artifact; do not repeat synthetic qualification |
| Actual DII deployment | Blocked | Approved runtime configuration and customer/provider authority; immutable image; active dedicated tunnel/origin; end-to-end readiness and origin protection |
| Security and privacy/legal | Blocked | Independent assessment, closure of Critical/High findings, privacy/legal acceptance and required agreements |
| Operations | Blocked | Named owners, SLO/alerting, incident response, backup/restore and recovery exercises |
| Controlled launch | Not authorized | Explicit written production deployment approval and separate customer/provider/route activation approval |

## Installation-mode correction

The customer installation architecture remains three selectable modes: standalone database-free; customer-owned PostgreSQL with DII-bundled adapters and customer-controlled schema application; and future MIS-backed persistence after MIS release and qualification. MIS is not a DII launch dependency.

The legacy `install-production-provider-config.py` remains a delegated-production-specific Secrets Manager installer. It requires delegated OIDC, a remote signer and provider configuration. It must not be presented as the universal three-mode installer. The current standalone generator is qualification-only and intentionally sets production release approval to false. The customer PostgreSQL plan remains unavailable pending adapter qualification and commercial release approval. No plan, template or green CI run overrides those gates.

## Immediate next work

1. Keep the three-mode installation contract and delegated-production installer boundaries explicit; do not force external OIDC/metadata/rate-limiter services on every customer.
2. Finish the customer-owned PostgreSQL installer and adapter qualification path only against an approved non-production target, preserving customer-controlled migrations and credentials.
3. Reconcile the candidate PR and obtain independent exact-head review.
4. Only after written release authorization, publish an immutable image, provision the approved provider configuration and activate the already-designed dedicated DII runtime/tunnel path. Preserve the shared Cloudflare Worker and MTS service.

No AWS or Cloudflare resources, secrets, database schemas, customer credentials or production traffic were modified during this recheck.
