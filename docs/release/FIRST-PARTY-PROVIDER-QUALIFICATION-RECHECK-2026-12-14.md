# First-party DII provider qualification recheck — 2026-12-14

**Disposition: BLOCKED — no live first-party production provider has been qualified.**

This began as a read-only evidence snapshot for PR #229. Following the owner's request to retire the temporary NAT, the DII-only IPv6 egress cutover and NAT cleanup were performed on 2026-12-14 and are recorded in section 6. No secret values, customer records, PostgreSQL credentials, or private key material were retrieved. No IAM, KMS, Cloudflare, DNS, tunnel, Worker, database, application runtime, or MTS resources were changed.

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

## 6. Temporary DII NAT retirement and IPv6 egress cutover

**Status: COMPLETED — NAT Gateway and its temporary supporting resources have been retired.**

The live inventory identified the only NAT Gateway in the AWS account as a temporary DII resource in `vpc-0f70c1ea3d369e288` (`metadusk-dii-production-vpc`), not an MTS NAT. It was created on 2026-12-13 and tagged for retirement after IPv6 migration.

### Evidence and cutover
- The DII EC2 instance `i-0886162025ac685f4` already had a global IPv6 address and an active `::/0` route through egress-only Internet Gateway `eigw-0d1b0f9c50c12693f`.
- Before cutover, its SSM agent used an IPv4 HTTPS connection through NAT. SSM Agent version `3.3.6133.0` supports dual-stack endpoints. The documented `Agent.UseDualStackEndpoint=true` setting was enabled in `/etc/amazon/ssm/amazon-ssm-agent.json` with Region `eu-north-1`.
- Added security group `sg-0907fa2bd5ea355f2` (`metadusk-dii-production-ipv6-https-egress`) with outbound TCP 443 over IPv6. Existing Cloudflare Tunnel egress on TCP/UDP 7844 remains in the original production security group.
- Removed the NAT default route from private route tables `rtb-0699b7a73aa3922f8` and `rtb-0bb1ea40d272ec6c6` before deleting the gateway.
- After route removal, the SSM agent reconnected over IPv6 to AWS Systems Manager dual-stack endpoints; live established sockets showed the instance's IPv6 address communicating with IPv6 AWS endpoints on TCP 443. SSM remained **Online**, and a subsequent read-only SSM command completed successfully.
- IPv6 HTTPS probes to SSM, SSM Messages, STS, KMS, Secrets Manager, ECR, and S3 dual-stack endpoints completed TLS/HTTP exchanges. The returned HTTP status codes were service-level unauthenticated responses (400/404/302/307), so this proves network reachability only—not successful AWS API authorization or KMS signing.
- The DII host had no running Docker containers at the time of inspection. No DII application workload or live customer database connection was tested.
- NAT CloudWatch metrics showed approximately 4.8 MB of traffic during the available post-creation observation window. VPC Flow Logs were not enabled, so historical NAT traffic cannot be conclusively attributed to a process. At the live socket inspection, the established IPv4 connection was the SSM agent; after the dual-stack change, its established connections were IPv6.

### Resources retired and final verification
- NAT Gateway `nat-086203c7d2c1471c6`: **deleted**.
- Elastic IP allocation `eipalloc-012dff031edc5a4e9` (public address `51.20.158.17`): **released**.
- Temporary NAT egress security group `sg-0db0b299a5e447d64`: detached and deleted.
- NAT-only subnet `subnet-0de3b0f9c2dd08ccd` and its route table `rtb-0212f3309bebdc3fe`: deleted after confirming no network interfaces remained.
- Both private route tables have no NAT default-route references.
- Final AWS verification found no remaining allocated Elastic IPs, no temporary NAT subnet, no DII NAT route, and the DII SSM managed node remained Online.

### Remaining IPv6-only constraint
The customer PostgreSQL endpoint has not been supplied. This NAT-free DII VPC has no IPv4 internet egress. A customer database must therefore expose a reachable IPv6/dual-stack endpoint or be reachable through separately approved private connectivity. An IPv4-only customer database will not be reachable from this VPC in its current NAT-free state. Do not silently recreate NAT or introduce a paid NAT alternative; treat customer DB reachability as a first-party production qualification gate.

The cutover did not modify the MTS VPC, the shared Cloudflare Worker, its bindings, any Cloudflare tunnel, DNS, IAM/KMS configuration, or customer data. The dedicated DII tunnel remains inactive and the first-party application is not deployed; production identity processing remains blocked.

## 7. Code changes on PR #229

The branch now:
- requires a customer CA file and explicit PostgreSQL certificate SAN hostname in first-party production;
- requires a dedicated federated KMS workload role and disables EC2 metadata credential fallback;
- locally verifies the synthetic Ed25519 KMS signature during provider qualification;
- clarifies that Access JWKS health alone is not proof of AWS STS federation.

These are fail-closed qualification improvements. They do not provision production resources or establish live provider readiness.

## 8. Release decision

**Do not approve first-party production, publish an image, deploy, activate a tunnel/route, or process live identity data.**

Re-run `npm run qualify:first-party-production` only after the customer PostgreSQL endpoint/CA/SAN and approved production KMS role/key configuration are supplied through the approved secret/configuration channel. Preserve the sanitized output with the exact commit and change record. Then complete the Cloudflare token/relay test, isolated recovery exercise, and independent security/privacy review.
