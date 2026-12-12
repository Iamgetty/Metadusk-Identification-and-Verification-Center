# MTS production VPC — artifact delivery implementation

Status: implementation branch; not deployed.

## Scope and sequencing

This implementation starts the MTS migration first, using only the existing dedicated production VPC:

- VPC: `vpc-001e54d388e980760` (`10.81.0.0/16`)
- Private subnet A route table: `rtb-07ee6bef17666a3f1`
- Private subnet B route table: `rtb-01ef8bf5ed54953b0`
- Existing deny-by-default MTS security group: `sg-08cb9539138a80869`
- Region: `eu-north-1`

Do not substitute the DII candidate VPC or any TradeMate resource. Do not remove the existing MTS staging container until a production MTS origin is deployed, verified and accepted.

## Implemented in this change

`template.yaml` defines the first bounded deployment prerequisite:

1. Private S3 bucket with Block Public Access, bucket-owner-enforced ownership, SSE-S3 encryption and versioning.
2. S3 gateway endpoint attached only to the two existing MTS production route tables.
3. One TCP/443 egress rule to AWS-managed IPv6 S3 prefix list `pl-682cc901`; it does not add general HTTPS egress or inbound access.
4. Dedicated EC2 artifact-reader role/profile limited to `s3:GetObject` on `releases/*`.
5. Dedicated GitHub Actions OIDC publisher role limited to `s3:PutObject` on `releases/*`, trusting only the configured repository/environment subject.
6. Bucket policy requires TLS and the VPC endpoint for artifact reads.

The GitHub workflow builds the production-forced image, runs no-persistence checks, typechecks/tests, scans for embedded secrets, validates the CloudFormation template, creates a content-addressed compressed image bundle, attests its build provenance and publishes only through OIDC from a manually dispatched run on `main` in the `mts-production-release` GitHub environment.

## Required GitHub environment configuration

Before a release can publish, configure GitHub environment `mts-production-release` with required reviewers and no self-approval. Add these environment variables after the CloudFormation stack is deployed:

- `MTS_ARTIFACT_PUBLISHER_ROLE_ARN`: stack output `ArtifactPublisherRoleArn`
- `MTS_ARTIFACT_BUCKET`: stack output `ArtifactBucketName`

The workflow deliberately has no AWS access from pull-request jobs.

## Latest focused AWS verification

Read-only inspection on 2026-12-12 confirmed:

- Both production private route tables still have only local IPv4/IPv6 routes and the existing IPv6 egress-only internet-gateway default route; the proposed S3 endpoint route is not present yet.
- `pl-682cc901` exists and is AWS-owned, named `com.amazonaws.eu-north-1.ipv6.s3`, with address family IPv6. This matches the template's intended IPv6-only S3 egress rule.
- The existing MTS security group still has exactly four egress rules: TCP and UDP 7844 to the two Cloudflare IPv6 ranges. No inbound rules or broad HTTPS egress were added.
- No MTS artifact CloudFormation stack exists in the inspected region.
- No AWS resource was created or changed by this verification.

## Not done by this PR

- No AWS stack has been deployed and no S3 bucket/object or endpoint has been created.
- No compute, AMI, EBS volume or instance profile attachment has been provisioned.
- No SSM path, interactive administration path, host bootstrap, or host-side provenance verifier has been enabled.
- No Cloudflare tunnel, service binding, DNS or route has been changed.
- No customer data, provider credentials or verification request is used.
- No database, queue, evidence store or customer identity persistence is introduced.
- MTS verification remains disabled under the existing no-persistence release policy.
- Smile ID is excluded from this initial launch scope.
- DII candidate VPC conversion and TradeMate infrastructure remain untouched by this migration work.

## Host migration blockers — next implementation gate

The artifact path alone is not a deployable host. Before provisioning compute, the follow-on change must close these specific gaps:

1. **Operator management:** the production VPC currently has no SSM interface endpoints or other approved operator channel. The existing deny-by-default security group does not permit SSM HTTPS. Do not open general outbound HTTPS or add interactive access as a shortcut. Produce a least-privilege, costed management design and keep any paid endpoint resources behind explicit approval.
2. **Provenance delivery and immutability:** the workflow creates a GitHub build-provenance attestation, but this change does not yet deliver a verifiable attestation bundle alongside the S3 image, nor enforce write-once semantics for a digest key. The host must reject an image unless its digest and trusted provenance both verify. A content-addressed object name and bucket versioning alone are not proof of immutability.
3. **Tunnel placement:** the existing shared Cloudflare gateway remains the intended public entry point. A connector must be placed inside the MTS production VPC and securely join the existing approved tunnel before changing the `MTS_BACKEND` origin. Do not create a new hostname or tunnel, expose the API publicly, or change the service binding before the new origin passes health checks.
4. **Runtime isolation:** host bootstrap must enforce non-root execution, bounded resources, read-only container filesystem, parser isolation and health-only operation. Verification POST must remain disabled.

## Deployment guardrail

After review and merge, do not deploy this stack automatically. First inspect the exact CloudFormation change set and confirm the bucket name, existing route tables, VPC endpoint policy and security-group diff. The gateway endpoint has no hourly endpoint fee, but S3 storage, requests and data transfer may incur usage charges. Compute and storage for the future MTS host will incur additional costs and require explicit approval. No stack deployment is authorized by this code change alone.

Only after the host-management, provenance and tunnel gates are reviewed should the production EC2 host be provisioned. Keep MTS in health/metadata-only staged mode; verification POST must continue to fail closed.
