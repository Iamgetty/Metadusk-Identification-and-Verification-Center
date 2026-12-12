# MTS production VPC — artifact delivery implementation

Status: implementation branch; no production resources deployed.

## Scope and sequencing

MTS moves first into the existing dedicated production VPC:

- VPC: `vpc-001e54d388e980760` (`10.81.0.0/16`)
- Private subnets: `subnet-021937fc2abbf6746`, `subnet-0f36b688f2be08ad7`
- Route tables: `rtb-07ee6bef17666a3f1`, `rtb-01ef8bf5ed54953b0`
- Existing deny-by-default MTS security group: `sg-08cb9539138a80869`
- Region: `eu-north-1`

Do not substitute the DII candidate VPC or any TradeMate resource. Do not remove the existing MTS staging container until a production MTS origin is deployed, verified and accepted.

## Implemented in code

`template.yaml` now defines:

1. Private S3 bucket with Block Public Access, bucket-owner-enforced ownership, SSE-S3 encryption and versioning.
2. S3 gateway endpoint attached only to the two existing MTS production route tables.
3. TCP/443 egress only to the AWS-managed IPv4 S3 prefix list `pl-c3aa4faa`, matching the S3 gateway endpoint's IPv4 route. No general internet egress is added.
4. Optional private SSM, ssmmessages and ec2messages interface endpoints in the two existing private subnets; disabled by default because they incur recurring hourly and data-processing charges.
5. A dedicated endpoint security group accepting TCP/443 only from the MTS host security group, plus matching restricted host egress.
6. Dedicated EC2 artifact-reader role/profile with `AmazonSSMManagedInstanceCore`, read-only `s3:GetObject` access limited to `releases/*`, and `ssm:GetParameter` limited to the single supplied Cloudflare token parameter ARN.
7. A reusable EC2 launch template restricted to the two existing private subnets, the existing MTS host security group and the dedicated instance profile. It requires IMDSv2, encrypted gp3 root storage, no public IPv4, termination protection and detailed monitoring; it does not launch an instance.
8. Dedicated GitHub Actions OIDC publisher role limited to `s3:PutObject` on `releases/*`, trusting only the configured repository/environment subject.
10. Bucket policy requiring TLS and the VPC endpoint for artifact reads.

The SSM interface endpoints incur hourly and data-processing charges per endpoint/AZ. Both `CreateMtsManagementEndpoints` and `CreateMtsProductionHost` default to `false`. The host condition also requires management endpoints to be explicitly enabled. A stack deployment with defaults does not create the SSM endpoints or compute; no production resources have been deployed and no cost has started.

The workflow builds the production-forced image, runs no-persistence checks, typechecks/tests, scans for embedded secrets, validates the CloudFormation template, creates a content-addressed image bundle, attests its build provenance, downloads the GitHub attestation bundle and trusted root, verifies them on the runner, and uploads all release artifacts through OIDC only from a manually dispatched `main` run in the protected `mts-production-release` environment.

`bootstrap-mts-host.sh` retrieves the bundle through the S3 gateway endpoint, checks its SHA-256, verifies the GitHub provenance offline using the downloaded bundle and trusted root, and only then loads and runs the production image with a read-only filesystem, non-root UID, dropped capabilities and resource limits. The existing MTS application policy continues to keep verification execution disabled. `configure-cloudflare-tunnel.sh` retrieves the existing tunnel token from the one SSM SecureString ARN supplied at stack deployment, writes it to a root-only token file, and installs (but does not start) a systemd connector unit using Cloudflare's `--token-file` support. The MTS container receives static address `172.21.0.5` on a dedicated `172.21.0.0/16` Docker bridge, preserving the existing Cloudflare VPC service-directory destination so the shared gateway mapping does not need to change. The connector runs on the host and reaches that bridge IP. The setup hard-checks the already-approved shared tunnel UUID and origin health; it does not create or alter tunnel configuration, hostname, DNS or Worker service bindings. The AMI must include Docker, AWS CLI v2, GitHub CLI, cloudflared (2025.4.0 or later for token-file support), curl and SSM Agent. The launch template requires the AMI ID as an explicit parameter and pins launch networking to one of the two existing private MTS subnets.

## Required GitHub environment configuration

Before a release can publish, configure GitHub environment `mts-production-release` with required reviewers and no self-approval. After the artifact stack is deployed, set:

- `MTS_ARTIFACT_PUBLISHER_ROLE_ARN`: stack output `ArtifactPublisherRoleArn`
- `MTS_ARTIFACT_BUCKET`: stack output `ArtifactBucketName`\n- `CloudflareTunnelTokenParameterArn`: supply the exact ARN of the existing approved shared-tunnel SecureString parameter as a CloudFormation parameter; the value is never displayed or read during stack deployment

The workflow deliberately has no AWS access from pull-request jobs.

## Deployment state

- No CloudFormation stack has been deployed; no bucket, endpoint, role, instance, AMI or storage volume has been created or changed.
- No SSM operator session has been opened.
- No Cloudflare tunnel, service binding, DNS or route has been changed.
- No customer data, provider credentials or verification request is used.
- No database, queue, evidence store or customer identity persistence is introduced.
- MTS verification remains disabled under the existing no-persistence release policy.
- Smile ID is excluded from this initial launch scope.
- DII candidate VPC conversion and TradeMate infrastructure remain untouched.

## Remaining implementation

1. Build and pin a hardened MTS host AMI containing the required runtime tools and SSM Agent. Do not install packages from public internet at boot.
2. Add the EC2 host resource to the deployment template with IMDSv2 required, encrypted gp3 root volume, no public IP, the existing MTS host security group, and the dedicated instance profile.
3. Build and pin the host AMI and verify the Cloudflare connector binary version supports token-file operation.\n4. Deploy the Cloudflare connector on the same host network namespace as the MTS API on the preserved `172.21.0.5:8080` Docker bridge origin, using the existing approved tunnel and the exact scoped SSM secret ARN. Do not create a new hostname or tunnel.
4. Verify the host's readiness and shared-gateway origin before changing the existing `MTS_BACKEND` service target.
5. Only then remove the old MTS staging origin. Keep DII VPC conversion after MTS is live in its dedicated VPC.

## Cost and change guardrail

The S3 gateway endpoint has no hourly endpoint fee; S3 storage and requests incur usage charges. Three SSM interface endpoints across two AZs have recurring hourly and data-processing charges. Compute and storage also incur charges. The code does not authorize deployment or paid resource creation. Keep verification execution disabled throughout the move.
