# MTS production deployment proposal

Status: **proposal only — not approved for provisioning or traffic**

## 1A. Live Cloudflare origin mapping — not production-qualified

A read-only Cloudflare service-directory lookup and AWS host/container inspection on 2026-12-12 resolved the existing `MTS_BACKEND` binding:

- Cloudflare service: `metadusk-mts-verification-api`, HTTP port `8080`, target `172.21.0.5`, using tunnel `2223bd35-8b99-424b-961b-7c1e32d46ffb`.
- The same tunnel connector container, `metadusk-identity-vpc-cloudflared`, is running on EC2 `i-0ecdbd413082e2c08` in the non-production VPC `vpc-07d8cf9f4f9a6ea1f`.
- Target `172.21.0.5:8080` maps to `mts-staging-api-release-b0aab80`, image `metadusk-verification:staging-5c5a0dd`. It is not the isolated MTS production-image qualification container and is not a production API.
- The separate production MTS VPC `vpc-001e54d388e980760` remains without a running EC2 workload.

Therefore the current shared gateway's MTS binding is configured, but its actual origin is a staging API on a non-production host. This is a confirmed launch blocker. The proposal does not authorize changing the binding, tunnel, host or service directory. Any correction must be a separate reviewed change using the existing shared `metadusk-identity` gateway and `/mts/` path; do not create a new hostname, tunnel or public ingress. Keep verification execution disabled.


This document defines the deployment shape for a dedicated Metadusk Trust Services (MTS) production-host candidate. The zero-hourly-cost production VPC foundation has now been created in `eu-north-1`; it has isolated subnets, an egress-only IPv6 gateway and narrowly scoped Cloudflare Tunnel egress rules. It has no compute, no public IPv4, no inbound rules, no NAT gateway and no VPC endpoints. This does not yet provide a running production service. Remaining inputs include approved compute cost, AMI, image registry, an approved origin for the existing shared Cloudflare Worker VPC service binding, restricted operator access, approved provider destinations and operational budget.

## 1. Current verified baseline

The following are observations from the current repository and read-only account inspection, not deployment approvals:

- AWS account: `661406600284`; inspected region: `eu-north-1` (Stockholm).
- Smile ID is excluded from the current launch scope. No Smile ID production secret, provider route, credential, country or partner qualification is part of this proposal.
- The currently identified MTS EC2 host is tagged `Environment=non-production`; it is not a production candidate.
- The existing non-production MTS instance profile is not a production role and must not be reused or expanded for production.
- The inspected Stockholm account inventory did not identify a production MTS host, load balancer, ECS cluster, Lambda function, launch template, Auto Scaling group or CloudFormation stack. This is a regional finding only; it is not a statement about regions that could not be inspected.
- DII and MTS share the existing `metadusk-identity` Cloudflare Worker gateway. Its `/mts/` dispatch and distinct `MTS_BACKEND` VPC service binding are the intended MTS ingress path. Do not create a separate MTS hostname, DNS record or tunnel for the API. The production destination behind `MTS_BACKEND` still requires exact read-only configuration verification and approved origin qualification.
- A separate MTS production VPC foundation now exists in `eu-north-1` as recorded in section 10. It is not connected to a workload yet.
- MTS is designed to be stateless and must not gain a database, durable queue, evidence store, result cache or customer identity store as part of this deployment.

## 2. Proposed target topology

Use one dedicated EC2 host in a customer-approved private subnet, with no public IPv4 address and no inbound security-group rules.

1. **MTS API container**
   - Built from the reviewed MTS production image produced by the repository's CI pipeline.
   - Non-root UID, read-only root filesystem, dropped Linux capabilities, no-new-privileges, bounded CPU/memory/PIDs/file descriptors, no core dumps, and only explicitly approved writable tmpfs mounts.
   - No direct public ingress. The API listens only on the private container network/interface required by the local Cloudflare connector.
   - Keep the existing production fail-closed behavior: verification POST remains HTTP 503 with `verification_disabled_by_no_persistence_policy` until a separate release decision explicitly resolves the policy gate.

2. **Existing shared Cloudflare Worker gateway**
   - Keep the existing `metadusk-identity` Worker as the single public gateway for DII and MTS.
   - MTS requests use the existing `/mts/` prefix and the distinct `MTS_BACKEND` VPC service binding; DII continues through `DII_BACKEND`.
   - The live Cloudflare Worker diagram confirms the `MTS_BACKEND` VPC service binding exists, but exposes only an opaque service ID; it does not establish which AWS VPC/service is behind that ID. Verify the binding target using the supported Cloudflare configuration surface before claiming production-origin connectivity. Do not add a new hostname, DNS record, tunnel, Worker or public ingress route.
   - Preserve the gateway's existing path isolation, cookie/header boundary, no-cache behavior and no cross-service fallback. Keep the AWS origin private and reachable only through the approved VPC service path.

3. **Isolated evidence parser**
   - Remains a separate disposable parser process/container with no network, no provider credentials, no durable writable storage and bounded IPC.
   - Preserve the parser socket ownership/mode checks and host-level systemd/cgroup restrictions already defined by the runtime qualification work.
   - Do not treat passing CI container isolation tests as proof of host-level isolation.

4. **AWS Systems Manager**
   - Do not enable interactive Session Manager access by default. Human operator access remains blocked pending an approved restricted operator identity and output/session-retention design. The fixed read-only SSM Run Command document may be used only after a named restricted role, exact trust policy, permissions boundary, connector identity switch and real negative-access tests are approved. Never execute host commands through the broad `AccountFullAccessRole` / `AdministratorAccess` principal.
   - Install and qualify the SSM agent and host logging/telemetry policy.
   - Use a dedicated production instance profile only if the approved host/runtime architecture requires one. Grant only exact, reviewed actions and resource ARNs for the selected production provider and signing configuration.
   - Do not attach the non-production MTS role or grant wildcard Secrets Manager access.

5. **Provider egress**
   - Permit outbound HTTPS only to the approved Cloudflare VPC service path and exact AWS control-plane/artifact endpoints required by the selected runtime. Provider egress is not enabled until a provider is selected, qualified and separately approved.
   - Security groups cannot express reliable FQDN allowlists. Enforce destination policy using an approved egress proxy/firewall or other reviewed network control; do not claim that a broad security-group egress rule is an FQDN restriction.
   - Do not send identity evidence or execute live provider jobs during host qualification.

## 3. Deployment boundary and release states

The host deployment and the verification activation are separate changes.

| State | Permitted behavior | Not permitted |
| --- | --- | --- |
| Host qualification | Boot the dedicated host, register with SSM, collect the fixed read-only qualification report, verify container hardening and tunnel connectivity to a non-sensitive health endpoint | Customer identity traffic, provider calls, evidence submission, country route activation |
| Production service staged | Run the reviewed MTS image with production policy forced; health/metadata endpoints only where approved; verification POST continues returning the existing 503 | Enabling verification by environment variable or bypassing the no-persistence gate |
| Provider qualification | Only after separate approval: test approved provider configuration using partner-authorized synthetic fixtures and documented sandbox/production test procedure | Real customer identity checks or broad launch traffic |
| Production activation | Only after independent security, privacy, legal, provider and operational sign-offs plus explicit change approval | Implicit activation caused by deployment, secret presence, country catalogue entries or successful health checks |

No provider credential is authorized by the existence of a secret or a catalogue entry. The host role must not receive provider access until the exact provider, purpose, contractual terms, legal scope, host controls and activation change are approved.

## 4. Inputs required before executable infrastructure code

These values must be confirmed from the actual AWS/Cloudflare configuration or approved by the infrastructure owner. Do not substitute guesses.

| Input | Required evidence |
| --- | --- |
| VPC ID and private subnet ID(s) | Created and verified; see section 10 |
| Availability target | Single-AZ acceptance or approved multi-AZ design |
| Instance architecture and size | Load/resource profile, parser resource limits, supported image architecture and cost approval |
| AMI | Supported OS image ID, patch baseline, architecture and hardening evidence |
| Outbound network path | IPv6 egress-only route and Cloudflare Tunnel-only SG egress are configured; provider/SSM/image-registry egress still needs an approved design |
| Image registry | Approved registry/repository, immutable digest and image provenance |
| Cloudflare tunnel | Dedicated tunnel identity, secret storage location, approved hostname and ingress mapping |
| MTS origin port/health route | Verified runtime configuration and health semantics |
| Production secret/KMS | Exact secret ARN, KMS key ARN, rotation owner and minimum IAM actions |
| Logging/telemetry | Approved sinks, redaction behavior, retention, access controls and no-sensitive-data evidence |
| Cost ceiling | Monthly budget including compute, EBS, NAT/egress, endpoints, logging and support |
| Operations | On-call owner, patching, backup/snapshot policy, incident response and rollback owner |

## 5. Host qualification acceptance criteria

Before any provider activation:

- A dedicated host is tagged and inventoried as production; it is not shared with TradeMate or non-production MTS.
- The host has no public IP, no inbound security-group rules and no SSH access path.
- The approved operator-access path is proven with a named restricted principal, audited fixed-command allowlist and negative-access tests. Do not grant interactive Session Manager or use the broad administrator connector. SSM command-output read actions may require wildcard resource scope; resolve that cross-project exposure before granting access.
- The production instance profile is separate from non-production and can access only approved resources.
- The exact MTS image digest is verified; image scanning, SBOM and provenance are retained.
- The host-level systemd, container, cgroup, swap, core-dump, filesystem, logging and telemetry settings pass the read-only qualification document.
- The parser sidecar passes runtime tests for isolation, IPC ownership, restart behavior, resource exhaustion and timeout handling on the actual host.
- Cloudflare can reach only the intended health endpoint; the origin is not directly reachable from the internet.
- Logs, metrics, traces, crash reporting and support tooling are shown not to capture identity evidence, biometrics, identifiers, provider payloads, authorization headers or secret material.
- A rollback to the disabled verification policy is rehearsed and evidenced.

The SSM qualification document in this branch's companion work is a read-only evidence collector; it does not provision or harden the host.

## 6. Provider qualification boundary — current launch scope

Smile ID is explicitly excluded from the current launch. This proposal therefore does not define provider-specific countries, document identifiers, biometric scope, credentials, callbacks or production endpoints.

No other provider is implicitly approved by this proposal. Before a provider is added, record its exact product and purpose, country/jurisdiction, API contract, partner entitlement, endpoint/egress requirements, data-processing and retention terms, callback behavior, test procedure and accountable owner. Use only partner-approved synthetic test fixtures under a separately approved qualification procedure.

The current callback relay and async integration remain disabled. Customer-owned durable correlation, replay protection, idempotency and final decision records must be designed and accepted before any asynchronous production route is enabled. MTS must not introduce durable customer identity state to solve this requirement.

## 7. Change sequence

1. Review and approve this topology and the cost/availability choices.
2. Verify the exact VPC, subnet, route, egress, AMI and image-registry inputs.
3. Submit a separate infrastructure-as-code PR with parameter validation, least-privilege IAM, security-group assertions and template tests.
4. Independently review and merge that PR only after exact-head CI passes.
5. Provision only after explicit approval of the exact resource plan and estimated recurring cost.
6. Run the fixed SSM qualification document and close every host-level evidence gap.
7. Qualify provider configuration using the approved partner evidence and test procedure.
8. Resolve the production no-persistence release policy through a separately reviewed design and change; do not silently remove the 503 gate.
9. Obtain security, privacy, legal, provider and operations sign-off.
10. Request explicit approval for the exact production activation, country routes and traffic scope.

## 8. Explicit non-goals

The VPC foundation recorded in section 10 has been created. This proposal does not provision compute, modify IAM, read secret values, create or update Cloudflare Workers, VPC service bindings, tunnels or DNS, change application runtime policy, activate any provider, enable customer callbacks, persist identity data, or send production verification traffic.


## 9. Read-only AWS network findings (eu-north-1)

A targeted EC2 inventory was completed after this proposal was opened. These facts materially narrow the deployment decision:

- The only identified MTS VPC is `vpc-07d8cf9f4f9a6ea1f`, CIDR `10.80.0.0/16`, tagged `Environment=non-production` and `CostLimit=USD-5-monthly`.
- Its only identified MTS subnet is `subnet-00cd6eedd1ae2dcbe` in `eu-north-1a`, tagged non-production, with `MapPublicIpOnLaunch=false`. Its associated route table `rtb-01a9f024579c3c363` nevertheless has a default route to Internet Gateway `igw-0a56dd0d4f55355d2`.
- The running MTS non-production instance `i-0ecdbd413082e2c08` is a `t3.small` in that subnet and currently has public IPv4 `13.60.48.144`. Its attached security group is `sg-0cd149c7d254fdb7f`.
- That attached MTS security group has no ingress rules. Its egress allows Cloudflare Tunnel TCP/UDP 7844 to the two configured Cloudflare IPv4 ranges, plus TCP 443 to `0.0.0.0/0` for SSM/maintenance. The latter is broad HTTPS egress, not an FQDN allowlist.
- The MTS VPC has no VPC endpoints in the inspected inventory. Its subnet uses the default network ACL, which permits all inbound and outbound IPv4 traffic.
- A separate, currently unattached security group `sg-073d2c835e311926a` in the same VPC allows TCP 22 from `0.0.0.0/0`. It is not attached to the identified running MTS instance, but it is an unsafe reusable configuration and must not be selected for production.
- The VPC has an attached Internet Gateway. No NAT gateway or production private-egress design was established by this targeted inspection.

**Decision:** do not promote or relabel this VPC, subnet, instance, security group or instance profile as production. Build a separately approved production network boundary, or obtain explicit architecture approval for a new isolated production VPC with private subnets and reviewed egress controls. The existing non-production subnet is not a private production subnet merely because automatic public-IP assignment is disabled.

The inventory also identified recent Amazon Linux 2023 x86_64 AMI candidates, but no AMI is selected here. An AMI must be pinned only after its kernel line, patch baseline, SSM agent, hardening and application compatibility are validated. Likewise, `t3.small` is a non-production observation, not a production sizing recommendation.

These findings are scoped to `eu-north-1`; they do not establish the state of regions unavailable to the inspection role.


## 10. Production VPC foundation — created and read-back verified

The following zero-hourly-cost network foundation was created in AWS account `661406600284`, region `eu-north-1`. It is separate from the existing non-production MTS VPC.

| Resource | ID / configuration |
| --- | --- |
| VPC | `vpc-001e54d388e980760`, `10.81.0.0/16` |
| IPv6 allocation | Amazon-provided `2a05:d016:f85:f600::/56` |
| Subnet A | `subnet-021937fc2abbf6746`, `10.81.0.0/20`, `2a05:d016:f85:f600::/64`, eu-north-1a |
| Subnet B | `subnet-0f36b688f2be08ad7`, `10.81.16.0/20`, `2a05:d016:f85:f601::/64`, eu-north-1b |
| Egress-only Internet Gateway | `eigw-002742bf971bb5d65` |
| Security group | `sg-08cb9539138a80869` |
| Route tables | `rtb-07ee6bef17666a3f1` and `rtb-01ef8bf5ed54953b0` |

Both subnet route tables have only the VPC-local routes plus IPv6 `::/0` through the egress-only Internet Gateway. There is no IPv4 default route. Public IPv4 auto-assignment and automatic IPv6 assignment are disabled. No Internet Gateway, NAT gateway, interface/gateway endpoint, EC2 instance, load balancer or public IPv4 address was created.

The security group has no ingress rules. Its only egress is TCP and UDP port 7844 to the two Cloudflare Tunnel IPv6 endpoint ranges `2606:4700:a0::/124` and `2606:4700:a8::/124`. It has no IPv4 egress and no port 443 egress. This is the documented Cloudflare Tunnel transport path; the endpoint ranges and ports are sourced from Cloudflare's [Tunnel firewall documentation](https://developers.cloudflare.com/tunnel/configuration/). Cloudflare documents TCP/UDP 7844 as required for Tunnel operation and port 443 as optional for update checks and Access JWT validation.

The VPC also contains its automatically created `default` security group, which permits all egress and self-referencing ingress. A production workload must attach only the dedicated `metadusk-mts-production-deny-by-default` group unless a separately reviewed rule requires another group. Never attach the default group as a convenience; doing so would defeat the intended egress restriction. Verify effective group membership after provisioning.

**Cost boundary:** the VPC, subnets, route tables, security group, Amazon-provided IPv6 allocation and egress-only Internet Gateway do not add hourly resource charges. Data transfer charges may apply if a workload sends traffic; this is not a guarantee of zero total AWS bill. No workload has been attached, so no traffic or data-transfer charge has been initiated by this setup.

**Remaining constraints:** the security group intentionally does not yet permit SSM, ECR/image pulls, Secrets Manager/KMS or any provider API. Do not broaden egress to `0.0.0.0/0` or `::/0`. Before compute is launched, design a zero-recurring-cost-compatible and auditable SSM/image delivery path, confirm whether IPv6-only operation is supported by the selected AMI and all required AWS/provider endpoints, and obtain explicit approval for any unavoidable compute, storage, logging or data-transfer charges. No production host is running in this VPC yet.


## 11. IPv6-only control-plane and image-delivery qualification

A documentation review of current AWS service endpoint support establishes that several required services have IPv6-capable public endpoints:

- **Systems Manager:** AWS documents IPv6-only outbound endpoints as `ssm.${region}.api.aws`, `ssmmessages.${region}.api.aws` and `ec2messages.${region}.api.aws`. SSM Agent initiates these connections; no inbound instance rule is required. In eu-north-1, the required operational path must at minimum cover SSM and ssmmessages; ec2messages applicability depends on the agent/region behavior. See [AWS SSM VPC connectivity guidance](https://docs.aws.amazon.com/systems-manager/latest/userguide/setup-create-vpc.html) and [message API behavior](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-setting-up-messageAPIs.html).
- **Private ECR image pulls:** AWS documents IPv6 dual-stack API endpoint `ecr.eu-north-1.api.aws` and OCI/Docker registry endpoint `<registry-id>.dkr-ecr.eu-north-1.on.aws`. AWS states that ECR access over IPv6 has no additional IPv6 access charge. See [ECR IPv6 request guidance](https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-requests.html) and [regional endpoint list](https://docs.aws.amazon.com/general/latest/gr/ecr.html).
- **S3:** AWS documents dual-stack S3 endpoints for IPv6 requests, which may be relevant to agent updates or image/layer delivery dependencies. See [S3 IPv6 access](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/ipv6-access.html).
- **Secrets Manager:** AWS documents dual-stack public endpoints supporting IPv4 and IPv6, including the regional endpoint naming pattern used by Secrets Manager. See [Secrets Manager access](https://docs.aws.amazon.com/secretsmanager/latest/userguide/asm_access.html).

**This is service capability evidence, not a tested host connectivity result.** No production host exists in this VPC, and no live endpoint reachability test has been run from its subnets.

### Security-group constraint and decision

The current production security group deliberately allows only Cloudflare Tunnel TCP/UDP 7844. The documented AWS service endpoints require HTTPS/TCP 443. Security groups accept IP/CIDR destinations, not hostname-based allowlists; adding broad `::/0` TCP 443 would defeat the current egress boundary. AWS endpoint IPv6 address sets can change, so hard-coding a few DNS answers is not an acceptable durable allowlist.

The following options are therefore **not approved or implemented**:

1. Broad IPv6 TCP 443 egress.
2. Paid interface VPC endpoints or NAT/network firewall resources, because they introduce recurring charges and conflict with the zero-recurring-cost constraint.
3. A host-based proxy as a presumed solution: it still needs a separately reviewed, enforceable network path and cannot be treated as a secure boundary merely because it applies hostname rules.
4. Adding AWS service CIDRs or DNS-resolved addresses to the security group without an update/rotation mechanism and explicit security review.

### Current qualification result

| Capability | Documentation status | Production VPC status |
| --- | --- | --- |
| Cloudflare Tunnel transport | IPv6 endpoint ranges and TCP/UDP 7844 documented | Narrow egress configured; no workload test |
| SSM Run Command / restricted operator path | IPv6-only service endpoints documented | Blocked by current SG egress policy and unresolved output-read scope; no restricted operator identity deployed |
| Private ECR pulls | IPv6 dual-stack API and OCI endpoints documented | Blocked by current SG egress policy; not tested |
| S3 dependencies | IPv6 dual-stack endpoints documented | Blocked by current SG egress policy; not tested |
| Secrets Manager | IPv6-capable dual-stack endpoint documented | Blocked by current SG egress policy; not tested |
| KMS | Exact production call path and IPv6 policy not qualified | Not allowed; not tested |
| Provider API egress | No provider selected/qualified for this proposal | Not allowed; not tested |

**Decision:** there is not yet a qualified zero-recurring-cost path for SSM administration, private image pulls and production secret retrieval that preserves the current deny-by-default egress boundary. Do not launch an EC2 host into this VPC on the assumption that IPv6 support alone solves network access. First obtain an approved design that provides narrowly enforceable HTTPS egress without broad CIDR access, or revise the budget constraint explicitly. Provider egress must be evaluated only after a provider is explicitly selected and qualified.


## 12. Account-level AWS-managed prefix-list inspection

A read-only inspection of AWS-managed prefix lists in account `661406600284`, region `eu-north-1`, was completed after section 11. This narrows which service destinations can be referenced in security-group rules without maintaining raw IP ranges manually.

| AWS-managed prefix list | Address family | Account observation | Relevance |
| --- | --- | --- | --- |
| `com.amazonaws.eu-north-1.ipv6.s3` | IPv6 | Present; one entry: `2a05:d030:6000::/40` | Candidate for narrowly scoped S3 IPv6 egress |
| `com.amazonaws.eu-north-1.ipv6.ec2-instance-connect` | IPv6 | Present | EC2 Instance Connect service only; not a substitute for SSM Run Command/State Manager or a restricted operator workflow |
| `com.amazonaws.global.ipv6.cloudfront.origin-facing` | IPv6 | Present | CloudFront origin-facing traffic; not an SSM/ECR endpoint allowlist |
| `com.amazonaws.eu-north-1.secretsmanager-managed-external-secrets` | IPv4 | Present | External-secrets managed integration; not a general IPv6 Secrets Manager prefix list |

No AWS-managed IPv6 prefix list for SSM, ssmmessages, ec2messages, ECR API or ECR OCI registry was returned by the regional inventory. No matching IPv6 AWS-managed prefix list was identified for KMS. This does not mean the public dual-stack endpoints are unavailable; it means there is no matching AWS-managed IPv6 prefix-list object available in this account/region inventory to reference directly in the security group.

The IPv6 S3 prefix-list entry is AWS-managed and can be referenced by security-group rules. AWS also documents IPv6 support for S3 gateway endpoints in commercial regions. A gateway endpoint is a distinct option from a billed interface endpoint; AWS gateway endpoints have no hourly or data-processing charge, although ordinary S3 request/storage/transfer charges and applicable data transfer still need review. Sources: [AWS-managed prefix lists](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-aws-managed-prefix-lists.html), [S3 gateway endpoint IPv6 announcement](https://aws.amazon.com/about-aws/whats-new/2025/11/ipv6-amazon-s3-gateway-interface-vpc-endpoints/), [gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html).

**Potential zero-hourly-cost improvement, not yet implemented:** an IPv6 S3 gateway endpoint associated with both production route tables, paired with the AWS-managed IPv6 S3 prefix list for TCP 443, may provide a narrow path for S3-hosted artifacts or ECR image layers. This does not solve ECR authentication/manifest access, SSM control channels, Secrets Manager or KMS. It is not a complete production bootstrap or operator-access path.

**No AWS resource was changed during this inspection.** The production VPC route tables and security group remain exactly as documented in section 10. Any S3 endpoint creation or SG rule addition requires a separate reviewed change and explicit authorization.


## 13. Narrow S3 artifact-delivery path — proposal only

The AWS-managed IPv6 S3 prefix list identified in section 12 creates a possible low-fixed-cost artifact path that does not require opening general HTTPS egress from the production host. This section defines a candidate design; it does not create an S3 bucket, endpoint, IAM role, object, route or security-group rule.

### 13.1 Delivery model

Prefer a CI-produced, immutable OCI image archive in a dedicated private S3 bucket over a direct ECR pull for the first production bootstrap iteration.

1. CI builds the reviewed MTS API and parser images from a pinned source commit and records their immutable digests.
2. CI produces an OCI image layout/archive (not a mutable tag-only reference), an SBOM, vulnerability-scan report, provenance/attestation and a SHA-256 manifest.
3. A release job signs the manifest/attestation using the repository's approved signing identity. The signing private key must remain in the CI trust boundary; it must not be copied to the EC2 host or committed to the repository.
4. CI uploads the release bundle to a dedicated private S3 bucket under a content-addressed key, for example `releases/sha256/<manifest-digest>/mts-release.tar`. Bucket versioning and object lock are separate governance decisions; do not enable object lock without retention/legal approval.
5. The production instance role receives read-only access to the exact release prefix. The host downloads through an IPv6 S3 gateway endpoint, verifies the manifest signature and every artifact digest locally, then imports the OCI archive into the pinned container runtime.
6. The host starts only the image digests explicitly approved by the release record. Rollback uses a previously approved immutable digest, never a mutable `latest` tag.

### 13.2 Required AWS controls

- Create a dedicated bucket in the approved region with Block Public Access enabled, bucket-owner-enforced object ownership, TLS-only access, encryption at rest, and no public ACL/policy.
- Prefer SSE-S3 for the initial artifact bundle if the threat model and compliance owner approve it; this avoids making KMS a bootstrap dependency. If SSE-KMS is required, separately qualify the KMS IPv6 path and key policy before implementation.
- Create an IPv6 S3 gateway endpoint and associate it with both production route tables. Apply an endpoint policy restricted to the exact bucket and required read actions.
- Add outbound TCP 443 to the production security group only for the AWS-managed IPv6 S3 prefix list `pl-682cc901` (regional entry `2a05:d030:6000::/40`). Do not add `::/0` egress.
- The instance profile must be a new production-only role. Scope `s3:GetObject` to the exact release prefix and `s3:GetObjectVersion` only if version-pinned retrieval requires it. Scope `s3:ListBucket` to the exact prefix only if the client genuinely needs listing; prefer passing the exact object key and omitting list permission.
- Enforce the endpoint path in the bucket policy using the exact VPC endpoint ID after creation. Deny non-TLS requests. Do not rely on security-group rules as a substitute for IAM/bucket policy.
- Do not grant the host `s3:PutObject`, bucket administration, delete, ACL mutation or access to unrelated buckets.
- Avoid logging signed URLs, authorization headers, object payloads or sensitive build metadata.

### 13.3 What this does and does not solve

| Requirement | Candidate result |
| --- | --- |
| Download an immutable release bundle from S3 | Supported in principle through the IPv6 S3 gateway endpoint |
| Avoid a recurring gateway-endpoint hourly charge | Yes; S3 requests, storage and transfer can still cost |
| ECR API authentication and OCI manifest lookup | Not solved; this design bypasses ECR at runtime |
| SSM Session Manager | Not solved |
| Secrets Manager and KMS retrieval | Not solved |
| Provider API egress | Not solved; no provider selected for this proposal |
| Host bootstrap / OS package installation | Not solved; use a prequalified AMI with required runtime and SSM agent baked in, or separately qualify an update path |
| Artifact authenticity | Only solved when signature verification is enforced on-host against a pinned trust root and CI provenance is independently verified |

The S3 gateway endpoint is a route-table construct; it is not an interface endpoint and does not create a private IP address for S3. IPv6 route behavior, endpoint policy, bucket policy, role policy and actual host connectivity must all be verified after an approved implementation. S3 gateway endpoints do not provide general internet access.

### 13.4 Acceptance tests before use

- Endpoint is attached to both intended route tables and only the production VPC.
- The S3 managed prefix-list route is present; no IPv4 or general IPv6 default route is introduced.
- Security-group egress contains only the approved Cloudflare Tunnel ranges and the S3 managed prefix list on TCP 443.
- A test role can fetch one exact test object and cannot list unrelated prefixes, write, delete or read another bucket.
- Bucket policy rejects requests not using the expected VPC endpoint and rejects non-TLS transport.
- Host retrieves the exact object by key, validates signature and SHA-256 digest, and rejects tampered, truncated, stale or unsigned artifacts.
- No artifact payload, signed URL, credential, secret or customer data appears in logs.
- CI retains the SBOM, provenance, scan result and signed release manifest for the approved retention period.
- Rollback to a prior approved digest is rehearsed without opening provider traffic.

### 13.5 Decision

This is the preferred next network implementation candidate because it can solve one bounded requirement without a recurring endpoint-hourly charge. It is not a production-ready path until the bucket, endpoint, IAM role, policy and tests are implemented in a separate reviewed infrastructure PR and the owner approves any S3 storage/request/transfer costs. No resource changes are authorized by this proposal.

## 14. Remaining blockers and evidence owners

The following items remain open. A code change or passing CI is not a substitute for host/provider evidence.

| ID | Unresolved item | What must be implemented or evidenced | Why it is not closed here |
| --- | --- | --- | --- |
| NET-01 | S3 artifact delivery | Separate IaC PR for private bucket, IPv6 gateway endpoint, narrow SG rule, least-privilege role/policies, signed OCI release pipeline and integration tests | Requires resource creation and incurs S3 storage/request/transfer costs; not authorized by this proposal |
| NET-02 | Operator administration | Choose and qualify SSM IPv6 egress with an enforceable dynamic destination policy, or approve a Cloudflare Access SSH/TCP administration design with dedicated hostname, identity policy and audited operator workflow | No SSM IPv6 prefix list was found; the existing shared Worker `/mts/` route and `MTS_BACKEND` binding are the API ingress contract; do not add an MTS hostname or DNS route |
| NET-03 | Production compute and AMI | Approve instance family/size, EBS size/encryption, architecture, pinned AMI, patch baseline and monthly cost; prove SSM agent/runtime compatibility | Compute and storage have recurring charges; zero-cost VPC does not supply a running host |
| NET-04 | Provider network | Only after a provider is explicitly selected: obtain its documented API hostnames and IPv6/IPv4 support; qualify exact outbound policy without broad egress | Partner endpoint and network behavior have not been evidenced |
| ID-01 | Country and document mapping | Record partner-approved exact API `id_type` and job/product identifiers for each of NG, KE, ZA, GH, EG, UG, RW and SN, with dashboard/export or partner confirmation | Display names and country approval do not prove API identifiers; do not guess |
| ID-02 | Provider entitlement and test protocol | Retain partner approval, production entitlement, biometric/liveness scope, rate limits, callback semantics and synthetic test procedure | Production secret existence is not proof of runtime entitlement or permission to use it |
| DATA-01 | Customer-owned async state | Specify customer-side durable correlation, idempotency, replay protection, callback receipt and final decision records; define the stateless MTS contract | MTS must not introduce a database, durable queue, result cache or identity store |
| SEC-01 | NP-01 logging and telemetry | On the dedicated host, enumerate journald, CloudWatch/agent, Cloudflare, reverse-proxy, APM, crash and support sinks; demonstrate redaction and access/retention settings | Source docs and tests exist; actual host/sink evidence is absent |
| SEC-02 | NP-02 runtime policy gate | Exercise all startup/bootstrap paths on the approved host and prove production policy is forced before config; test inherited environment and override attempts | Source-level gate/tests exist; actual host paths are unverified |
| SEC-03 | NP-03 sensitive memory | Capture bounded runtime evidence for cleanup paths and document unavoidable JS/V8/native allocator copies; prove identifiers never enter logs/errors | Source-level cleanup exists; runtime evidence is absent and JS strings cannot be reliably zeroized |
| SEC-04 | NP-04 parser failure cleanup | Run parser timeout, malformed input, crash, restart and resource exhaustion tests on the actual host; verify process/cgroup cleanup | Source-level cleanup exists; host behavior is unverified |
| SEC-05 | NP-05 startup policy | Verify the installed systemd unit, container entrypoint, standalone and embedded/custom launch paths force production policy | Source-level policy exists; actual service/container state is unverified |
| SEC-06 | NP-06 host data remnants | Verify swap, coredumps, hibernation, kernel crash dumps, snapshots/backups, EBS encryption and host/agent memory capture; collect read-only evidence | Example coredump policy exists; host-wide controls and external capture paths are unverified |
| SEC-07 | NP-07 parser isolation | Verify actual socket peer/process identity, root-owned runtime directory, systemd sandbox, namespaces, seccomp, capabilities, inherited FDs, restart and overload behavior | Native launcher/tests exist; effective host configuration and peer identity evidence are absent |
| REL-01 | Release qualification | Pin image digest, scan and sign artifacts, retain SBOM/provenance, run host qualification and rollback rehearsal | No production host or immutable release artifact has been qualified |
| REL-02 | Production activation | Independent security, privacy, legal, provider and operations sign-off plus explicit country/traffic change approval | Production POST must remain HTTP 503 under the no-persistence policy until a separate reviewed decision |

### Closure rule

Close a row only when its implementation is merged through normal review and its stated evidence is attached to the release record. Do not mark a blocker complete because a document exists, a resource is merely present, a health endpoint responds, or CI passes. Keep verification POST disabled until the production activation decision is independently reviewed and explicitly approved.


## 15. Operator access alternative — Cloudflare Access for Infrastructure

A current Cloudflare design may avoid adding AWS SSM endpoint egress to the production security group. Cloudflare Access for Infrastructure supports SSH access through Cloudflare Tunnel, short-lived SSH certificates based on Access authentication, per-target/per-username policies and SSH command logging. Cloudflare documents that the tunnel connector establishes outbound connections and does not require inbound firewall ports. See [SSH with Access for Infrastructure](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/ssh-infrastructure-access/), [Tunnel connectivity](https://developers.cloudflare.com/cloudflare-one/networks/connectivity-options/) and [published application protocols](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/).

### Candidate model

- Install a pinned, verified `cloudflared` connector on the dedicated production host; it uses the already-qualified outbound Cloudflare TCP/UDP 7844 path.
- Keep the SSH daemon bound only to loopback or the private host interface reachable by the local connector. Do not add a security-group ingress rule, public IP, public SSH listener or reusable SSH key.
- If this operator-access alternative is selected and separately approved, use a dedicated administration hostname/tunnel identity distinct from the existing shared API Worker route. Put it behind Cloudflare Access for Infrastructure; enforce named operator identities, MFA/IdP posture, device posture where available, per-target and per-username rules, and short-lived SSH certificates.
- Restrict the SSH account to a non-root operator with audited elevation. Disable password authentication and direct root login. Use a narrowly scoped sudo policy for the read-only qualification commands; do not expose a general root shell by default.
- Send SSH command audit records to an approved sink with explicit retention and redaction controls. Prove that command logging does not capture secrets or customer identity data.
- Keep the MTS API hostname and administration hostname as separate Access applications and policies. Do not reuse an API policy for operator access.

### Trade-offs and gates

This is an alternative operator access plane, not AWS Systems Manager. It does not register the host as an SSM managed node, provide SSM Run Command/State Manager/Patch Manager, or make the existing SSM qualification SSM document runnable. If this option is selected, create a separately reviewed read-only qualification runner (or retain a separately approved SSM path) and preserve the same fixed command allowlist and evidence integrity requirements.

The existing shared API Worker route is not to be replaced or duplicated. Any separate administration hostname is a different operator-access plane and remains optional and separately gated. No tunnel route, DNS record, Access application, SSH daemon or host configuration is changed by this proposal. Confirm domain and Zero Trust entitlement, hostname ownership, connector placement, Access policy, audit sink, operator identities and operational ownership before implementing that separate access plane.

### SSM IPv6 qualification note

AWS documents IPv6-only SSM operation using dual-stack endpoints and SSM Agent version 3.3270.0 or later, configured with `UseDualStackEndpoint: true`; this establishes client capability, not an egress policy. AWS still requires the instance to reach the regional SSM and ssmmessages endpoints over HTTPS. The current security group has no TCP 443 egress and the account inspection found no matching AWS-managed IPv6 SSM prefix list. Do not open broad IPv6 HTTPS egress to make SSM work. See [AWS IPv6-only SSM patching tutorial](https://docs.aws.amazon.com/systems-manager/latest/userguide/patch-manager-server-patching-iPv6-tutorial.html), [SSM endpoints](https://docs.aws.amazon.com/general/latest/gr/ssm.html) and [SSM connectivity troubleshooting](https://docs.aws.amazon.com/systems-manager/latest/userguide/troubleshooting-ssm-agent.html).

### Decision

Cloudflare Access for Infrastructure is the leading zero-new-AWS-endpoint-cost candidate for operator shell access, subject to account entitlement and policy validation. It must not be silently substituted for SSM in the deployment plan. Choose one explicitly, then build and review its least-privilege access configuration and a qualification evidence path. No Cloudflare or host changes are authorized here.
