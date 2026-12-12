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
- Host bootstrap that verifies the image digest and offline provenance before loading/running the container; it also binds the image tag to the verified source commit. Runtime uses non-root UID, read-only filesystem, dropped capabilities and resource limits.
- MTS container's private Docker bridge address fixed at `172.21.0.5:8080` to preserve the existing Cloudflare service-directory destination.
- Connector setup that reads the existing tunnel token only from a specifically supplied SSM SecureString ARN, writes a root-only token file and installs (but deliberately does not start) a systemd unit.
- Packer AMI definition and provisioner for pinned AL2023 x86_64, exact Docker package, checksum-verified AWS CLI/GitHub CLI/cloudflared, SSM Agent and Docker services, bounded Docker logs, and no baked credentials. Builder uses private IP only and requires a runner with private network reachability.
- CloudFormation host and SSM interface endpoints are explicitly opt-in. Both creation parameters default to `false`; the artifact bucket, S3 gateway endpoint and IAM roles can be deployed without an AMI. Host creation requires explicit endpoint creation, an accepted AMI ID and exact tunnel-token SSM/KMS ARNs; CloudFormation Rules reject incomplete host inputs.

## Current remaining implementation

1. Run the new private-network Packer build to produce and pin a hardened AL2023 AMI. The build uses an exact source AMI ID, pinned AL2023 repository release snapshot, exact Docker package version and required SHA-256 inputs for AWS CLI, GitHub CLI and cloudflared. It builds outside the MTS production VPC, with no builder public IP or production IAM role. Do not install mutable packages from the public internet at host boot.
2. Validate the CloudFormation template and scripts, including conditional resource/output behavior, policy scoping, subnet/SG selection and launch-template configuration.
3. Complete protected GitHub environment configuration and release evidence.
4. Only with explicit authorization for recurring endpoint and compute/storage costs, deploy the artifact foundation, enable SSM endpoints, and launch the private host.
5. Publish and bootstrap the approved MTS image, configure the connector, and verify the existing gateway origin before touching staging.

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

Last reconciled against the implementation branch: PR #224, `implementation/mts-production-vpc-artifact-path`. The artifact workflow, CloudFormation foundation, host bootstrap, connector setup and Packer AMI build definition/provisioner are present in code. The artifact stack can now be deployed before the AMI is built; host creation is guarded by CloudFormation Rules requiring the accepted AMI, SSM endpoints and exact tunnel-token secret/KMS ARNs. The Packer build has not been run; no source AMI, build subnet, runner security group or release checksums have been supplied. No production AWS or Cloudflare state has been changed. The Packer HCL formatter passed on the preceding validation run after its alignment correction. That run's CloudFormation step was cancelled when a newer commit arrived, so it did not validate the corrected template. The latest commit repairs the template parameter block, removes the accidental duplicated tail, and gates the launch template and outputs with the host condition. The latest exact-head MTS artifact workflow is running; no green result is claimed yet. The AMI provisioner checks that the pinned GitHub CLI supports offline attestation verification with a custom trust root. No AWS stack, AMI, host, SSM endpoint or production connector has been deployed. The latest exact-head MTS artifact validation is still in progress. The corresponding platform CI run has passed all jobs, including MTS isolated runtime qualification, security/SBOM checks, SDKs, service tests and release-gate checks. Next: validate the Packer HCL and CloudFormation template on the exact PR head, pin the Packer plugin lock file, then continue host/origin handoff only after the required cost and deployment approvals.
