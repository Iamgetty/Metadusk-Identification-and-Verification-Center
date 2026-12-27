> **SUPERSEDED FOR FIRST-PARTY DII LAUNCH (2026-12-27).** This qualification procedure targets the legacy PostgreSQL-backed `first-party-production` profile. It does not qualify the approved database-free State Authority profile. Follow [the canonical DII launch path](../../../docs/launch/DII-CANONICAL-LAUNCH-PATH.md).

# First-party DII production qualification

**Status:** Qualification tooling implemented; live customer/provider evidence is pending. This procedure is read-only with respect to customer schema and AWS key lifecycle. It does not publish an image, change Cloudflare, change IAM, deploy a Worker, or approve production release.

## 1. Optional customer-database storage plug-in

This section applies only when a customer selects the customer-owned database storage mode for a first-party DII deployment. It is not a prerequisite for DII as a product, and it does not authorize Metadusk or DII to create, provision, host, or own a database. The customer supplies an existing database endpoint and controls its lifecycle. If this storage mode is not selected, do not run these PostgreSQL checks; qualify the customer's selected storage provider instead.

Provide the customer-owned database endpoint using the restricted DII runtime role. Mount the issuing CA chain at an absolute, non-writable path and set:

- `IDENTITY_CUSTOMER_DATABASE_URL`: customer PostgreSQL connection URL. Do not put it in tickets or logs.
- `IDENTITY_POSTGRES_SSL_CA_FILE`: mounted, non-writable customer-approved CA PEM path (mandatory in first-party production).
- `IDENTITY_POSTGRES_SSL_SERVERNAME`: exact DNS SAN hostname expected in the server certificate (mandatory; do not rely on an implicit hostname).

The live qualification command for this selected plug-in establishes a TLS-verified PostgreSQL connection, checks PostgreSQL 14+, confirms the connected database/runtime role, calls the least-privilege role verifier, checks the complete ordered migration ledger and SHA-256 checksums without applying SQL, and checks RLS coverage for tenant-scoped tables. These checks qualify the customer's database integration; they do not provision a database for DII. A successful TLS connection verifies the chain and hostname; it does not establish the customer's broader network or backup posture.

Before running, customer DBA must confirm the migration bundle has already been applied through customer change control using a separate migration role. The DII runtime does not apply migrations. No credentials or CA material should be committed.

## 2. AWS KMS effective IAM and key policy

Provision two customer/Metadusk-approved Ed25519 KMS keys (active and next/verification overlap) in the configured region. Each key must be enabled, `ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`, and tagged with:

- `metadusk:tenant-id` = configured DII tenant
- `metadusk:key-namespace` = configured DII namespace
- `metadusk:purpose` = `identity-signing`

Configure temporary workload credentials (no long-lived access keys), `IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN`, role trust, key policy and IAM policy. First-party production requires `AWS_EC2_METADATA_DISABLED=true`; it must not silently fall back to the EC2 instance profile. The runtime qualification exercises the actual AWS API operations: `DescribeKey`, `GetPublicKey`, `ListResourceTags`, `Sign`, and `DescribeKey` health check. It verifies a synthetic Ed25519 signature locally. Thus an AWS success demonstrates effective permission through both IAM and the KMS key policy for the role used in that run. It does not create, rotate, disable or delete keys.

Capture the assumed role ARN, account, region, key ARNs, CloudTrail event IDs and policy revision in the restricted evidence record. Do not paste credentials or signed assertions into the PR.

## 3. Cloudflare workload identity and email relay

**Important distinction:** the Cloudflare/AWS workload OIDC exchange described here authenticates the DII service workload to infrastructure (for example, AWS KMS and the email relay). It is not a customer login provider, does not make Google/Microsoft/Okta/Auth0 a DII dependency, and does not replace DII's native first-party identity-provider and IAM capabilities.

Configure the DII workload signing key as a protected owner-only file, the canonical first-party issuer `https://<approved-oidc-host>/aws-email-oidc`, token endpoint `https://<access-protected-host>/aws-email-oidc/token`, and a dedicated Cloudflare Access audience. The issuer must be independently controlled for DII, publish valid OIDC discovery/JWKS over HTTPS, and must not reuse the TradeMate-tagged AWS OIDC provider or any `*.trademate.cfd` issuer. The token endpoint may use a separate hostname when the Cloudflare Tunnel routes that path to the DII service and enforces the approved Access service-token policy.

For the AWS STS web-identity exchange performed by the first-party KMS signer, the IAM OIDC provider must use the exact configured issuer URL and list `sts.amazonaws.com` as an allowed client ID. The dedicated `MetaduskDIIProductionFirstPartyKmsSigningRole` trust policy must require the exact provider, `aud=sts.amazonaws.com`, and `sub=metadusk-dii-identity`; do not broaden the subject to email-relay or wildcard values. The proxy accepts only this subject for the STS exchange and limits the signed assertion lifetime to 120 seconds. The relay's separate Access-protected workload assertion uses the configured Access audience and is not the AWS STS trust subject. Configure the Cloudflare Access application/audience and relay provider secrets out of band.

Do not treat a passing local or mocked OIDC test as proof that AWS trusts the issuer. Before live qualification, independently verify the issuer's discovery document and JWKS, the AWS IAM OIDC provider URL/client-ID list, the role trust conditions, and Cloudflare Access audience. Record provider ARN, issuer URL, role ARN, policy revision and a successful read-only `AssumeRoleWithWebIdentity`/KMS qualification in restricted evidence. No provider, role, policy, key, Worker or tunnel is created or modified by this procedure.

The live check validates Cloudflare Access signing-key availability, performs an actual `AssumeRoleWithWebIdentity` exchange as part of the KMS probe, and calls the authenticated relay `/health/provider` endpoint. The KMS probe also verifies the returned Ed25519 signature locally against the public JWK. It does not send a customer email. After health qualification, a separately approved controlled test may send to an internal test mailbox using synthetic account data; record message/provider IDs without recipient tokens.

The issuer host publishes discovery/JWKS; the separate token endpoint host must be protected by Cloudflare Access and routed through the approved tunnel to the DII service. The production environment must use the deployed customer-approved values; example domains are not production evidence.

## 4. Run the live qualification

From the release checkout on the intended DII host, with production profile variables injected from the approved secret manager:

```bash
cd apps/identity-core
npm run qualify:first-party-production
```

The command prints only check IDs, pass/fail and safe descriptions. Provider errors and secrets are suppressed. A failed check exits non-zero. Preserve the JSON output as a restricted evidence artifact and record the exact commit, runtime version, host identity, timestamp and change ticket alongside it.

Expected checks when the customer-database plug-in is selected:
- `customer-postgres-connectivity`
- `customer-postgres-runtime-role`
- `customer-postgres-schema-checksums`
- `customer-postgres-rls`
- `aws-kms-iam-key-policy`
- `cloudflare-workload-oidc`
- `cloudflare-email-relay-provider`

The command requires `IDENTITY_PRODUCTION_RELEASE_APPROVED=false`; qualification is deliberately separate from release approval.

## 5. Backup/restore and independent review

Use the isolated [first-party recovery drill runbook](FIRST-PARTY-RECOVERY-DRILL-RUNBOOK.md) to plan and record the customer-approved restore exercise. Use the [independent security and privacy review scope](../../../docs/security/INDEPENDENT-SECURITY-REVIEW-SCOPE.md) to commission and evaluate an external assessment. Neither document authorizes a production restore or certifies that an independent review has occurred.

The customer owns database backups, PITR/WAL, replication, RTO/RPO, secret recovery and restore authorization. Run the customer disaster-recovery procedure in an isolated environment with synthetic identities and non-production keys. Evidence must include:
- backup integrity and encryption verification;
- restore from a declared recovery point and measured RTO/RPO;
- schema/migration checksum and role/grant verification after restore;
- reconciliation of session, OAuth, federation and account revocations so restore cannot resurrect credentials;
- KMS access recovery and key/JWKS overlap verification;
- rate-limiter and email provider recovery;
- fail-closed behavior when revocation state or signing keys are unavailable;
- dual approval and an incident/change record.

An independent security reviewer must assess threat model, identity lifecycle, OAuth/OIDC, MFA/recovery, database privileges/RLS, tenant isolation, key custody/rotation, workload federation, logging/privacy, incident response and recovery evidence. Track findings with severity, owner, remediation commit and retest evidence. Critical/high findings block release. Metadusk cannot self-certify an independent review.

## 6. Current disposition

The executable live qualification harness is present. No customer database endpoint/CA/hostname, AWS workload role/key policy, or Cloudflare production relay credentials were supplied to this repository task, so no live external provider check is claimed as passed. Backup/restore exercises and independent assessment require the customer's authorized environment and an independent reviewer. Do not mark these gates complete based on mocked CI tests.
