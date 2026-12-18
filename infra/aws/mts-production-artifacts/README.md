# Current authoritative status — 2026-12-18

This section supersedes the 2026-12-12 status checkpoint below wherever it conflicts.

- MTS production EC2 host `i-04fdfcc376e4303a6` is running in its dedicated VPC `vpc-001e54d388e980760` (`10.81.0.0/16`), private address `10.81.14.71`, with no public IPv4. EC2 instance and system status checks are `ok`.
- The production API container `mts-production-api` is healthy; `mts-production-parser` is running. The host's `cloudflared-mts` systemd service is active. MTS verification execution remains disabled; readiness is not approval to enable live verification.
- The existing private S3 artifact bucket `metadusk-mts-prod-artifacts-661406600284-eu-north-1` is present. The production artifact publisher role exists; its last successful use was 2026-12-12T21:55:51Z, corresponding to successful workflow run `49030956987`.
- The MTS VPC retains its S3 gateway endpoint and its two SSM interface endpoints in one Availability Zone. These are existing resources; this update does not add, remove or resize them.
- The shared `metadusk-identity` Worker retains the `MTS_BACKEND` binding. MTS VPC Service `01a24093-3b3f-7492-8339-6ad95914c235` targets `172.21.0.5:8080` over the approved shared `metadusk-identity-vpc` tunnel. Cloudflare reports that tunnel healthy with active connectors. The MTS route readiness probe previously returned HTTP 200; the shared Worker and tunnel were not changed in this audit.
- **Repository rename correction:** read-only AWS IAM inspection on 2026-12-18 confirms the live `MetaduskMTSProductionArtifactPublisher` trust policy already names the canonical repository identity `Iamgetty@157662827/Metadusk-Identification-and-Verification-Center@1478458729` and remains restricted to the `mts-production-release` GitHub environment. The CloudFormation template default and allowed value are aligned to that same identity. The separate `MetaduskMTSGitHubPersonaSandboxSyncRole` is also scoped to the canonical repository but remains restricted to its existing `feat/mts-persona-multiframe-evidence-docs` branch subject; its workflow use was observed on 2026-12-18. No live IAM policy was changed.
- No MTS EC2, VPC, security group, route, endpoint, S3 object, SSM parameter, secret, Cloudflare binding, tunnel, DNS route, provider or verification state was changed.

---

# Historical status — 2026-12-12 (superseded by the 2026-12-18 update above)

This section supersedes older progress checkpoints below wherever they conflict. Older entries are retained as historical implementation notes, not current status.

- The Packer build is complete. The approved, clean-instance-validated AMI is `ami-04cf3425331776865` in `eu-north-1`; its exact source/tool inputs and run UUID are recorded in `packer/mts-host-ami-manifest.json` and `packer/README.md`.
- The temporary private build VPC, runner, NAT gateway, EIP, validation instance, temporary security groups, route tables and temporary IAM roles/profiles were deleted after validation. Only the AMI and encrypted root snapshot remain.
- The MTS production artifact CloudFormation template, release workflow, bootstrap and Cloudflare connector setup are implemented in PR #224.
- Latest PR head at this checkpoint: `7c7c8c4d7ee090672c3886f2ec34039962dd0126`.
- Verification Platform CI run `49024751463` (#5909) passed all 11 jobs and MTS production artifact validation run `49024751451` (#119) passed on that exact head. The artifact publication job was skipped as intended for PR validation.
- PR #224 remains open and unmerged. There are no submitted reviews, review comments, or review threads. Independent review and any required branch-protection approval remain outstanding.
- No production CloudFormation stack, artifact bucket, SSM endpoint or MTS host has been deployed. No production secret has been created/read/changed, and no Cloudflare Worker, tunnel, route, hostname or DNS configuration has been changed.
- The MTS production host and private SSM interface endpoints remain opt-in. Production deployment, recurring paid infrastructure, tunnel-token provisioning, traffic cutover and verification enablement still require their separate approvals. Keep MTS verification execution disabled.

---

# MTS production VPC — implementation ledger

**Status:** implementation in PR #224. Code changes only; no production deployment or paid resource creation.

## Fixed migration path

1. Deliver a verified, immutable MTS production image through the private artifact path.
2. Build and pin the hardened host AMI.
3. Provision the MTS host in the existing dedicated MTS production VPC, using private subnets only and no inbound access.
4. Run the API at the existing Cloudflare VPC service-directory destination, `172.21.0.5:8080`, and verify readiness.
5. Install and start the connector for the already-approved shared Cloudflare tunnel; do not change the gateway Worker, tunnel ID, hostname, DNS or service-directory mapping unless separately approved.
6. Verify the new MTS production origin end-to-end.
7. Only after acceptance, retire the old MTS staging origin.
8. Only after MTS is separated, continue the DII candidate-VPC conversion.

Do not reorder these steps or use the DII candidate VPC or TradeMate infrastructure as the MTS destination.

## Destination — existing MTS production VPC

- Region: `eu-north-1`
- VPC: `vpc-001e54d388e980760`, CIDR `10.81.0.0/16`
- Private subnets: `subnet-021937fc2abbf6746` and `subnet-0f36b688f2be08ad7`
- Existing route tables: `rtb-07ee6bef17666a3f1` and `rtb-01ef8bf5ed54953b0`
- Existing deny-by-default security group: `sg-08cb9539138a80869`
- No public IP, inbound rule, broad internet egress, new hostname or new tunnel.

## Implemented in PR #224

- Private versioned S3 artifact bucket, Block Public Access, bucket-owner-enforced ownership, SSE-S3 and conditional write-once release uploads.
- S3 gateway endpoint on the existing MTS production route tables and restricted S3-prefix-list egress.
- GitHub OIDC publisher role restricted to the approved repository/environment subject.
- Release workflow for production-forced image build, no-persistence checks, tests/typecheck, secret scanning, content-addressed bundle, provenance attestation and protected manual publication.
- Host bootstrap verifies digest and offline provenance before loading/running containers and binds the image tag to the verified source commit. It launches the API plus a separate networkless evidence-parser sidecar, sharing only a 16 MiB memory-backed tmpfs AF_UNIX socket volume. The parser has bounded CPU/memory/PIDs/file descriptors, zero swap, no capabilities and a dedicated socket healthcheck; the API retains the fixed `172.21.0.5:8080` origin, non-root UID, read-only filesystem, dropped capabilities and resource limits.
- MTS container's private Docker bridge address fixed at `172.21.0.5:8080` to preserve the existing Cloudflare service-directory destination.
- Connector setup that reads the existing tunnel token only from a specifically supplied SSM SecureString ARN, writes a root-only token file and installs (but deliberately does not start) a systemd unit.
- Packer AMI definition and provisioner for pinned AL2023 x86_64, exact Docker package, checksum-verified AWS CLI/GitHub CLI/cloudflared, SSM Agent and Docker services, bounded Docker logs, and no baked credentials. Builder uses private IP only and requires a runner with private network reachability.
- CloudFormation host and SSM interface endpoints are explicitly opt-in. Both creation parameters default to `false`; the artifact bucket, S3 gateway endpoint and IAM roles can be deployed without an AMI. Host creation requires explicit endpoint creation, an accepted AMI ID and exact tunnel-token SSM/KMS ARNs; CloudFormation Rules reject incomplete host inputs.

## Current remaining implementation

1. Finalize the Packer build inputs and private runner path. AWS read-only inspection in `eu-north-1` identified the current Amazon-owned x86_64 AL2023 kernel 6.18 candidate as `ami-0f53bc3455039192a` (`al2023-ami-2023.12.20261211.0-kernel-6.18-x86_64`, created 2026-12-11, deprecation scheduled 2027-03-11). Its exact repository snapshot is `2023.12.20261211`. This is a candidate only, not yet approved or committed as a build input. The exact Docker package version and vendor SHA-256 values for AWS CLI, GitHub CLI and cloudflared still need authoritative verification. A private builder subnet/SG and a runner with private network reachability must also be established; do not reuse the existing MTS production VPC or the current public-facing non-production host as a build runner.
2. Validate the CloudFormation template and scripts, including conditional resource/output behavior, policy scoping, subnet/SG selection and launch-template configuration.
3. Complete protected GitHub environment configuration and release evidence.
4. Only with explicit authorization for recurring endpoint and compute/storage costs, deploy the artifact foundation, enable SSM endpoints, and launch the private host.
5. Publish and bootstrap the approved MTS image, configure the connector, and verify the existing gateway origin before touching staging.

## Builder-network discovery (read-only, 2026-12-12)

A fresh `eu-north-1` EC2 inventory found no existing dedicated private build subnet or private Packer runner. The only private subnets are the two dedicated MTS production subnets and the existing MTS non-production subnet; the latter is not an approved builder network. The only running EC2 instances are the TradeMate staging host and the existing Metadusk DII/MTS host, both with public IPs; neither is suitable or approved as a private Packer runner. The default VPC subnets are public. Therefore, the private build subnet, runner reachability and runner-restricted security group remain genuine prerequisites; no existing host or production subnet will be repurposed. This was a read-only inventory; no network or compute resources were created or changed.

## Upstream artifact digest verification (read-only, 2026-12-12)

Verified exact Linux amd64 asset digests from the official GitHub Releases API metadata and recorded them in `packer/README.md` (commit `0e9360ec8327e090179aa957350f1fe424be6a1a`): GitHub CLI `2.107.0` archive SHA-256 `3ff57ee1d323cf8ccb836f8fa4e59b9490aec0ebf596478e90f2ddd796bbb270`; cloudflared `2026.12.0` binary SHA-256 `55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef`. The GitHub CLI release is marked immutable; cloudflared's release is not, so its digest must still be checked at build time. These are evidence-backed candidate pins, not yet approved Packer build inputs.

AWS CLI remains unresolved: AWS's official installation guide documents PGP signature verification for versioned ZIPs, but the guide does not provide a vendor SHA-256. The exact Docker package version in AL2023 snapshot `2023.12.20261211` is also unresolved. Do not substitute guessed values. No builder network/runner was found in the read-only inventory, and no build or AWS resource creation was performed.

## Build-input blockers reduced (2026-12-12)

- AWS CLI is now pinned to `2.43.7`, the version at the head of the official AWS CLI v2 changelog as of this checkpoint. The Packer provisioner no longer asks for a nonexistent published ZIP SHA-256. Instead it imports the AWS CLI Team public key published in AWS's install guide, checks the exact primary fingerprint `FB5DB77FD5C118B80511ADA8A6310ACC4672475C`, downloads the versioned ZIP and detached signature, and rejects the installer unless GnuPG reports a valid signature from that exact key. The key's published expiry is 2027-07-01, so it is valid at this checkpoint.
- Docker is pinned to `25.0.16-1.amzn2023.0.5`, present in AWS's official AL2023 package inventory for snapshot `2023.12.20261021`. The newer `2023.12.20261211` release notes do not list Docker among core updated packages. The pinned snapshot `dnf` install is the definitive compatibility test and must fail closed if the RPM is absent; no automatic version fallback is permitted.
- The GitHub CLI and cloudflared Linux amd64 SHA-256 digests remain recorded in the Packer README. The artifact workflow now includes regression assertions for the AWS CLI signing-key fingerprint, detached-signature verification command and versioned installer URL.
- Code commits: `39a5fbc000d354d56252aae7005cb1a933180950` (Packer input cleanup), `2857b861d54aeaf926dd8456da89add9083a2a97` (AWS PGP verification), and `8d8cef5c3d89af8aab31a155500ce155714bbe99` (documented exact candidate pins).
- Remaining blocker is now chiefly the private builder network/runner path and its cost/approval boundary. No runner/subnet/security group or AMI has been created. No Packer build or production change has occurred. CI has not yet been run on these new code commits; the earlier green CI evidence remains scoped to commit `1067e3a709e5110011018e267cf272eed0c72275`.

## CI finding and exact false-positive handling (2026-12-12)

The first full validation attempt on the AWS-signature implementation exposed a Gitleaks `generic-api-key` false positive on line 96 of `packer/install-mts-host-runtime.sh`. The value is the public AWS CLI Team PGP verification key copied from AWS's official install guide; it is not a credential or private key. Added one exact commit/file/rule/line fingerprint to `.gitleaksignore` with an explanatory comment. This is a narrowly scoped allowlist entry; all other secret scanning remains enabled. The failing job was run #5869, job ID `150762351985`; it stopped at Gitleaks before dependency/SBOM checks. The artifact validation workflow and other platform jobs were still running at the last inspection. A fresh run is required to verify the exact allowlist entry.

## Hard boundaries

- Persona sandbox integration is complete; do not redo it.
- Smile ID is excluded from this initial launch.
- MTS remains stateless and database-free. Verification execution remains disabled.
- Do not persist customer identities, credentials, evidence or screening results in MTS.
- Do not touch PR #187.
- Do not remove the old MTS staging workload before the new production origin is verified and accepted.
- Do not change TradeMate infrastructure or make TradeMate a launch prerequisite.
- Do not read, print, copy into logs or expose production secret values.
- No production deploy, secret mutation, route/DNS/tunnel/Worker change, provider activation or paid infrastructure without the required explicit authorization.
- No Render checks; current hosting verification is Cloudflare and AWS only.

## Progress checkpoint

Reconciled against PR #224 branch `implementation/mts-production-vpc-artifact-path`.

- Exact-head artifact validation run #79 on commit `166b9bbbe76d29f43ca9496ee8729326df075c5b` passed all 11 validation steps, including no-persistence/typecheck/tests, Packer 1.3.9 initialization/plugin resolution, CloudFormation lint, production image build, secret scan and fail-closed assertions. Its S3 publication job was skipped as designed.
- Platform CI run #5827 on the same commit passed all reported jobs, including service/SDK/identity tests, PostgreSQL integration, parser seccomp qualification on x86_64 and ARM64, dependency/security/SBOM checks and the release gate.
- Review of the first production bootstrap uncovered a missing deployment step: the API's production readiness contract requires the isolated AF_UNIX evidence-parser sidecar, but the initial bootstrap launched only the API. This has now been corrected in the branch.
- The bootstrap now creates/validates a 16 MiB tmpfs-only Docker volume, launches the parser with `--network none`, no capabilities, read-only image, bounded CPU/memory/PIDs/file descriptors, zero swap and a socket healthcheck, then starts the API with the same IPC volume and the fixed `172.21.0.5:8080` origin. It refuses an incorrectly configured existing IPC volume and does not start the API until the parser socket is healthy.
- The artifact validation workflow now asserts the parser isolation, tmpfs IPC, socket path, healthcheck, fixed API address and runtime limits are present in the bootstrap script. The latest implementation commits are `6eaa7622f26dfeecede70dd170c4c28f6a4048ae` and `33704c109d041a0d8c264ad380ade8330a63bd4`; the progress ledger is recorded in `48f10787033b7c7461a8eefcd386d785183ca183`. The exact-head workflow for commit `33704c109d041a0d8c264ad380ade8330a63bd4` is pending.
- Exact-head artifact validation run `49012623595` on commit `1067e3a709e5110011018e267cf272eed0c72275` passed all 11 steps, including Packer 1.3.9 plugin resolution, CloudFormation lint, production-forced image build, secret scanning and fail-closed assertions. The S3 publication job was skipped.
- Exact-head Verification platform CI run `49012623636` on the same commit passed all jobs, including identity/PostgreSQL tests, both architecture parser seccomp qualifications, isolated MTS production-image runtime qualification, SDK/service tests, dependency/security/SBOM checks and the production release gate.
- The artifact workflow's Packer initialization was previously blocked by GitHub API rate limiting. Commit `1067e3a709e5110011018e267cf272eed0c72275` supplies the read-only Actions token to Packer plugin resolution; the exact-head run above confirms the correction.
- No Packer AMI build has been run. The AL2023 AMI candidate and release snapshot were identified read-only; they are not yet approved build inputs. Docker package version, official release checksums and a private build runner/subnet/security group remain unresolved.
- No AWS stack, artifact bucket, SSM endpoint, AMI, host, production connector, production secret, Cloudflare Worker/tunnel/route or DNS state has been changed. No production deployment or paid resource creation has occurred.
- The host and SSM endpoints remain opt-in, with explicit cost and deployment approval required. MTS verification execution remains disabled pending separate acceptance.
