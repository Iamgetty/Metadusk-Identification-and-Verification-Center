# First-party DII provider qualification recheck — 2026-12-14

**Disposition: BLOCKED — no live first-party production provider has been qualified.**

This is a read-only evidence snapshot for PR #229. It records configuration metadata only; no secret values, customer records, PostgreSQL credentials, or private key material were retrieved. No IAM, KMS, Cloudflare, DNS, tunnel, Worker, database, or production runtime resources were changed.

## 1. Customer-owned PostgreSQL

**Status: NOT TESTED — customer connection material is not available in this task.**

No customer PostgreSQL endpoint, runtime-role credentials, CA chain, or certificate SAN hostname has been supplied. Therefore DII has not connected to a customer database and has not verified the actual server certificate, database identity, least-privilege grants, migration ledger/checksums, or tenant RLS state.

The first-party production preflight now requires:
- `IDENTITY_CUSTOMER_DATABASE_URL` using the customer's restricted runtime role;
- `IDENTITY_POSTGRES_SSL_CA_FILE` pointing to the customer-approved CA PEM;
- `IDENTITY_POSTGRES_SSL_SERVERNAME` set to the exact certificate DNS SAN;
- `IDENTITY_AUTO_MIGRATE=false`.

The live qualification command performs TLS-verified connectivity, PostgreSQL version and role checks, read-only migration/checksum verification, and RLS coverage checks. It never applies customer migrations. The customer DBA must apply the reviewed migration bundle through separate change control before the live qualification run.

## 2. AWS KMS and IAM

**Status: BLOCKED — production role and production Ed25519 keys are not provisioned.**

Read-only AWS inspection in account `661406600284`, region `eu-north-1`, found:

- `MetaduskDIIProductionRuntimeRole` is trusted by EC2 only. It has no attached managed policies and three inline policies for ECR pull, the DII Cloudflare tunnel secret, and SSM core operations. None grants KMS access.
- The available DII-tagged Ed25519 signing keys are explicitly non-production TradeMate/staging keys. Their tenant/namespace tags do not match a first-party DII production installation.
- The existing `MetaduskDIITradeMateKmsSignerRole` policy permits metadata inspection and signing only against those two TradeMate staging keys. Its trust and resource scope are not an approved first-party production configuration.
- A separate first-party staging Ed25519 key is pending deletion. It is not a production key and must not be reused.
- No dedicated first-party DII production KMS signing role or production-tagged Ed25519 active/next key pair was found.

The current first-party production preflight and environment template now require an explicit `IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN` and `AWS_EC2_METADATA_DISABLED=true`. This prevents accidental fallback to the EC2 instance profile. The qualification harness now verifies the KMS signature locally against the returned public JWK. The real KMS probe will exercise the actual STS `AssumeRoleWithWebIdentity` exchange and effective IAM/key-policy permissions when the approved role and keys exist.

**Required next:** provision a dedicated production role and two production Ed25519 keys under a separate approved change. Scope `kms:DescribeKey`, `kms:GetPublicKey`, `kms:ListResourceTags`, and `kms:Sign` to those exact key ARNs; constrain signing to `ED25519_SHA_512`; ensure the key policies and role trust restrict the approved issuer, `sts.amazonaws.com` audience, and `metadusk-dii-identity` subject. Do not modify or reuse TradeMate, MTS, or staging keys.

## 3. Cloudflare workload identity and email relay

**Status: PARTIALLY CONFIGURED — live authentication and delivery are NOT VERIFIED.**

Read-only Cloudflare inspection found the `metadusk-dii-email-relay` Worker and the expected secret names `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, and `RESEND_API_KEY`. Secret values were not read. Its non-secret `DII_OIDC_ISSUER` binding points to the shared `metadusk-identity` Worker JWKS issuer.

An Access application named **Metadusk DII AWS workload token endpoint** exists for `dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token`; its policy is service-token-only. AWS also has an OIDC provider registered for `dii-aws-oidc.trademate.cfd/aws-email-oidc`. These are distinct hostnames. Before a live token exchange, confirm the deployed custom-domain/Worker mapping and reconcile the endpoint origins with the DII preflight contract, which requires the workload issuer and token endpoint to share an origin.

The presence of Worker bindings and Access policy metadata does not prove that service-token authentication, issuer/JWKS validation, AWS STS federation, relay authorization, or Resend delivery succeeds. No email was sent. The live qualification harness will call the authenticated relay provider health endpoint without sending an email.

The shared `metadusk-identity` Worker and its DII/MTS backend bindings were inspected and left unchanged. The MTS service boundary was not modified.

## 4. Backup, restore, and operational recovery

**Status: NOT QUALIFIED.**

No production customer backup was accessed and no restore was run. Before launch, the customer and DII operator must run a controlled recovery exercise in an isolated environment using synthetic identities and non-production keys. Evidence must cover backup integrity/encryption, restore point, measured RTO/RPO, migration and role verification, revocation reconciliation (so restore cannot resurrect sessions or credentials), KMS/JWKS recovery, rate-limit and email recovery, and fail-closed behavior when required state or signing is unavailable.

Record the change ticket, dual approvals, recovery point, operator, timestamps, and sanitized results. Do not run restore tests against the live customer database.

## 5. Independent security and privacy review

**Status: NOT COMPLETED.**

An independent reviewer must assess the threat model, registration and account lifecycle, OAuth/OIDC, MFA and recovery, PostgreSQL privilege/RLS boundaries, tenant isolation, KMS and workload identity, email delivery, audit/log privacy, incident response, and recovery evidence. Critical/high findings block release. Metadusk implementation tests and internal review are not a substitute for an independent assessment.

## 6. Code changes on PR #229

The branch now:
- requires a customer CA file and explicit PostgreSQL certificate SAN hostname in first-party production;
- requires a dedicated federated KMS workload role and disables EC2 metadata credential fallback;
- locally verifies the synthetic Ed25519 KMS signature during provider qualification;
- clarifies that Access JWKS health alone is not proof of AWS STS federation.

These are fail-closed qualification improvements. They do not provision production resources or establish live provider readiness.

## 7. Release decision

**Do not approve first-party production, publish an image, deploy, activate a tunnel/route, or process live identity data.**

Re-run `npm run qualify:first-party-production` only after the customer PostgreSQL endpoint/CA/SAN and approved production KMS role/key configuration are supplied through the approved secret/configuration channel. Preserve the sanitized output with the exact commit and change record. Then complete the Cloudflare token/relay test, isolated recovery exercise, and independent security/privacy review.
