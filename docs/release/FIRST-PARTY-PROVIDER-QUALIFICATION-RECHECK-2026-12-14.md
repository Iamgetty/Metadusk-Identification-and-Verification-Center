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
- The only DII AWS OIDC provider found is tagged `Environment=NonProduction` and `Purpose=Cloudflare SES relay workload identity`; its client ID is `sts.amazonaws.com`. It is not a production issuer registration and must not be treated as one.

The current first-party production preflight and environment template now require an explicit `IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN` and `AWS_EC2_METADATA_DISABLED=true`. This prevents accidental fallback to the EC2 instance profile. The qualification harness now verifies the KMS signature locally against the returned public JWK. The real KMS probe will exercise the actual STS `AssumeRoleWithWebIdentity` exchange and effective IAM/key-policy permissions when the approved role and keys exist.

**Required next:** provision a dedicated production role and two production Ed25519 keys under a separate approved change. Scope `kms:DescribeKey`, `kms:GetPublicKey`, `kms:ListResourceTags`, and `kms:Sign` to those exact key ARNs; constrain signing to `ED25519_SHA_512`; ensure the key policies and role trust restrict the approved issuer, `sts.amazonaws.com` audience, and `metadusk-dii-identity` subject. Do not modify or reuse TradeMate, MTS, or staging keys.

## 3. Cloudflare workload identity and email relay

**Status: PARTIALLY CONFIGURED — live authentication and delivery are NOT VERIFIED.**

Read-only Cloudflare inspection found the `metadusk-dii-email-relay` Worker and secret bindings named `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, and `RESEND_API_KEY`. Secret values were not read. The current Worker source references `RESEND_API_KEY` but does not reference the two `CF_ACCESS_*` secrets; treat those as unused/legacy bindings pending owner confirmation, and do not delete or rotate them in this read-only task. Its non-secret `DII_OIDC_ISSUER` binding is currently `https://metadusk-identity.metadusk.workers.dev/aws-email-oidc`.

An Access application named **Metadusk DII AWS workload token endpoint** exists for `dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token`; its policy is service-token-only. AWS has an OIDC provider registered for `dii-aws-oidc.trademate.cfd/aws-email-oidc`. The live Cloudflare Tunnel configuration intentionally separates these hosts: discovery/JWKS paths are routed on the issuer hostname, while the token endpoint path is routed on the token hostname with Access required. Both routes point to `http://metadusk-dii-identity:8788`. DII preflight was found to incorrectly require a shared origin; that restriction has now been removed and covered by a regression test. The remaining live gate is to prove actual Access assertion validation and AWS STS role assumption using the approved first-party production role and keys.



**Issuer mismatch requiring correction:** the AWS IAM OIDC provider is registered for `https://dii-aws-oidc.trademate.cfd/aws-email-oidc`, while the relay Worker currently verifies against the `metadusk-identity.metadusk.workers.dev` issuer above. The DII `createAwsWorkloadOidc` adapter uses one issuer for both AWS STS identity tokens and email-relay assertions. Therefore the DII runtime issuer, AWS IAM OIDC provider trust, and relay Worker's `DII_OIDC_ISSUER` must be aligned to the same canonical issuer before either AWS STS federation or relay assertion validation can pass. Do not change the Worker variable or IAM provider as part of this read-only task; select and approve the canonical issuer, then update the three sides together under change control.



The relay Worker source validates the DII assertion's exact issuer, audience, subject, purpose, time bounds and signature against the JWKS at `DII_OIDC_ISSUER`; therefore the issuer mismatch above is a functional blocker, not just a naming difference.

The presence of Worker bindings and Access policy metadata does not prove that service-token authentication, issuer/JWKS validation, AWS STS federation, relay authorization, or Resend delivery succeeds. No email was sent. The live qualification harness will call the authenticated relay provider health endpoint without sending an email.

The shared `metadusk-identity` Worker and its DII/MTS backend bindings were inspected and left unchanged. The MTS service boundary was not modified.



### Workload OIDC tunnel placement

The active `metadusk-identity-vpc` tunnel is healthy and has active connectors. Its OIDC ingress maps issuer discovery/JWKS and the Access-protected token endpoint to `http://metadusk-dii-identity:8788`. The connector origin IP `13.60.48.144` maps to EC2 instance `i-0ecdbd413082e2c08`, named **Metadusk DII and MTS production**. This is the older combined DII/MTS host, not the dedicated DII production EC2 instance. The separate `metadusk-dii-production-vpc` tunnel is inactive, and its current ingress configuration contains only a catch-all `http_status:404` route with WARP routing disabled; it is not ready for cutover. Do not change the active shared tunnel or its routes as part of this qualification; any migration to the dedicated DII host requires a separately approved plan to configure the dedicated tunnel, validate its private origin and health, and preserve MTS.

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
