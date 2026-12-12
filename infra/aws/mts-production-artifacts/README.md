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

## Deployment guardrail

After review and merge, do not deploy this stack automatically. First inspect the exact CloudFormation change set and confirm the bucket name, existing route tables, VPC endpoint policy and security-group diff. The gateway endpoint has no hourly endpoint fee, but S3 storage, requests and data transfer may incur usage charges. Compute and storage for the future MTS host will incur additional costs and require explicit approval. No stack deployment is authorized by this code change alone.

## Next engineering gate

The next change must provide a verifiable, low-cost host bootstrap and operator-management path that works with the existing deny-by-default IPv6 egress. It must verify GitHub provenance offline or through a separately approved trust path before importing the image. Only after this gate is reviewed should the production EC2 host be provisioned. Keep the MTS service in health/metadata-only staged mode; verification POST must continue to fail closed.
