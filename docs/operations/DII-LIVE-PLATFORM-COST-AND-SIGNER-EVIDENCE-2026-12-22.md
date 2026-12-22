> **OWNER DECISION — 2026-12-22.** Cost and billing verification are post-launch review items. They are not launch blockers and must not be included in the list of what prevents DII launch. Preserve the evidence below for post-launch spend reconciliation and optimization. This does not authorize new spend or infrastructure changes.

---

# DII live platform, cost and signer evidence — 2026-12-22

**Disposition:** operational evidence snapshot; cost findings are for the post-launch review and do not independently block launch.  
**Change type:** read-only AWS/Cloudflare/GitHub inspection and repository documentation only.  
**Cost disposition:** post-launch billing, allocation and optimization review; USD 0.00 is not a pre-launch gate.  
**Production boundary:** no resource, key, secret, route, deployment, migration or traffic setting was changed during this inspection.

## 1. AWS billing evidence

Read-only AWS Cost Explorer queries were run for the connected AWS account, with UnblendedCost and a filter excluding Credit and Refund record types. Values below are sums of the returned service-group amounts, calculated with decimal arithmetic.

| Period | Gross unblended usage, excluding credits/refunds | Estimate status |
|---|---:|---|
| 2026-11-01 to 2026-12-01 | USD 27.7590067823 | Final |
| 2026-12-01 to 2026-12-22 | USD 65.7571937530 | Estimated |

The December period is month-to-date and estimated. The account-wide result is not a project-specific invoice. Cost Explorer grouping by TAG:Project returned only the untagged Project$ group; the current evidence cannot allocate those charges among DII, MTS, TradeMate or other workloads. The net total after credits/refunds was a small negative amount in both periods; this is not proof of zero usage or zero gross charges.

**Post-launch review finding:** the connected AWS account does not have evidence of USD 0.00 usage. Do not net credits/refunds against usage to claim zero. Do not infer DII-only cost from account-wide totals. Reconcile DII allocation and optimization after launch.

## 2. AWS DII resources observed in eu-north-1

The read-only inventory confirms existing, active resources associated with DII:

- A running production-labelled DII EC2 instance (t3.small).
- An active metadusk-dii-kms-signer Lambda and its CloudFormation stack.
- An active metadusk-dii-audit-witness-v3 Lambda and its CloudFormation stack.
- Enabled DII Ed25519 KMS signing keys, including active and next first-party token-signing keys.
- An enabled MAS-to-DII request signing key and a DII-to-MAS response signing key.
- DII Secrets Manager token material, DynamoDB audit tables and an S3 audit archive.
- A deployed API endpoint for the KMS signer and a separate audit-witness endpoint.

These are existing account resources, not resources created by this turn. Their existence does not establish service health, live request routing, independent trust, backup/restore, operational acceptance or zero cost.

The DII first-party token-signing keys have explicit tenant, purpose and key-namespace tags. The observed MAS-to-DII request and DII-to-MAS response signing keys were enabled and exposed public keys, but their KMS resource tags did not establish the same tenant/purpose/namespace mapping. A trusted key registry and owner-approved certificate/key lifecycle are still required before those keys can be accepted as production service identities.

The KMS signer Lambda's environment is configured with active/verification key IDs, tenant/namespace and a Secrets Manager token reference. The live qualification workflow expects the signer to report provider aws-kms and independently verifies a synthetic signature. No successful workflow_dispatch run of that live qualification was found for the current mainline commit.

## 3. Deployed Cloudflare signer path and source/configuration mismatch

The connected Cloudflare account inventory confirms the following deployed DII components:

- metadusk-dii-signer is deployed and has a service binding to metadusk-dii-signer-canary.
- metadusk-dii-signer-canary is deployed and has the secret binding names MDI_SIGNING_KEYS_JSON and MDI_SIGNER_SHARED_SECRET.
- The downloaded deployed canary source references the secret-backed Ed25519 signing-key JSON and does not reference AWS KMS, an AWS API endpoint or the KMS signer authorization binding.
- The deployed main signer source forwards health, key and sign requests through DII_NATIVE_SIGNER. It does not call the AWS KMS signer endpoint.
- The main signer has a DII_KMS_SIGNER_AUTHORIZATION binding in settings, but the deployed source path inspected here uses the native signer service binding.
- The deployed DII State Authority Worker has a Durable Object namespace binding for tenant state and a service binding to the main signer. It is one optional state arrangement, not a universal DII dependency.
- The deployed metadusk-identity gateway has separate DII and MTS backend VPC service bindings plus a DII State Authority service binding. No binding or route was changed. This shared gateway coupling requires an explicit MTS isolation review before launch.

This is a material implementation mismatch: the currently observed Cloudflare signer path uses a Worker-held private JWK, while the AWS KMS signer is a separately deployed resource and the current DII live qualification workflow expects an AWS KMS-backed signer. The presence of both systems does not prove that the KMS signer is on the active request path.

**Required fix before live qualification:** choose one owner-approved signer path. If AWS KMS remains the required key custody boundary, update the dedicated Worker source/configuration to use the KMS endpoint, remove the private-JWK Worker path from the active signing route, verify request authentication and key-set agreement, and then qualify the deployed path. This is a design/code recommendation only; no Worker deployment, binding change, key rotation or secret change is authorized here. Do not silently switch the active signer.

## 4. Cloudflare billing and usage evidence

Cloudflare account and Worker settings were readable, but the account subscription, billing history and credits endpoints returned HTTP 403 because the connected Cloudflare authorization lacks billing:read (Billing Read) scope. No subscription price, invoice total, usage charge, credit or overage evidence could be verified.

The account currently has deployed Workers using usage_model standard, a deployed Durable Object namespace for DII state, and persistent observability settings on some Workers. A read-only D1 inventory returned no D1 databases. The standard usage-model label is not billing evidence and does not prove the Workers, Durable Object, observability, requests, storage or data transfer are free.

**Post-launch review finding:** Cloudflare cost status is UNKNOWN until an account owner reconnects with billing:read access and provides complete subscription, invoice and usage evidence. Do not claim USD 0.00 from unavailable billing data.

## 5. TradeMate and MTS isolation evidence

- TradeMate PR #405 is merged: its tenant-scoped customer identity RLS migration and isolated PostgreSQL checks are now in the repository. It has not been applied to a customer database.
- TradeMate PR #406 is merged: CI runs delegated registration/lifecycle conformance against the current DII mainline using synthetic data and disposable PostgreSQL.
- The AWS inventory still shows a TradeMate staging RDS instance and a separate TradeMate production EC2 host. Neither is a customer-owned database endpoint for the eight-profile customer-owned-database arrangement.
- No external customer database URL, CA bundle, role mapping, migration approval or tenant-binding evidence was supplied.
- MTS has its own production host and backend resources. The shared Cloudflare gateway's MTS binding remains unchanged; no MTS resource or configuration was modified.

The TradeMate customer-owned database profile remains unqualified. The merged PRs establish code and synthetic CI behavior only.

## 6. Required operator decisions and next qualification steps

1. **Signer:** approve whether AWS KMS is the mandatory private-key custody boundary. Reconcile the live Worker-held JWK path with the separately deployed KMS signer before any deployment or live test.
3. **Key trust:** register the MAS request and DII response public keys against independently verified tenant/service identities, add verifiable key metadata/ownership, and qualify rotation, revocation and compromise response. Do not infer identity from KMS alias names alone.
4. **Transport:** MAS #44 now requires a durable replay ledger for signed DII responses in both registration and subject-resolution clients; MAS #45 supplies an atomic MAS-owned PostgreSQL replay adapter and CI integration. The source-level replay requirement is implemented, but production pool composition, actual MAS mTLS client certificate, DII trust bundle, service identity mapping, RFC 9421/RFC 9530 live exchange, freshness, response binding and failure recovery still require live synthetic-only qualification. No live transport qualification is claimed.
5. **Tenant/subject evidence:** MAS PR #36 now supplies an Ed25519 verifier and a read-only PostgreSQL evidence repository, with synthetic signature, scope and revocation tests. The production evidence issuance/revocation workflow, MAS key resolver, database pool and DII operator-module composition remain unconnected; no live evidence records have been issued. Connect those components to the actual MAS authority and durable mapping records, then qualify freshness, revocation and fail-closed behavior.
6. **MAS durability:** the merged PostgreSQL adapter is CI-conformant only. A customer/operator must supply the database endpoint, CA, least-privilege role, backup/restore and operational evidence. The database migration remains manual and is not applied.
7. **Eight profiles:** execute the 18 required checks against each selected real provider combination. The optional State Authority profile must not be imposed on the other seven profiles.
8. **Isolation:** resolve the shared gateway's DII/MTS binding boundary without changing MTS resources, routes or traffic.

## 7. Actions not performed

No AWS resource was stopped, resized, deleted or provisioned. No KMS key was created, rotated or disabled. No secret value was read or printed. No Cloudflare Worker, binding, Durable Object, route, tunnel, plan or secret was changed. No production database migration, DII/MAS deployment, TradeMate customer connection, MTS change or traffic change was performed.


## 8. Subsequent source merge and live KMS signer result

After the read-only inventory above, DII PR #372 was merged. It changes the repository source so the dedicated Cloudflare signer proxies to the existing AWS KMS signer API, requires the AWS KMS provider identity, validates the KMS public-key set and verifies returned Ed25519 signatures at the edge. The reviewed Wrangler configuration now contains the KMS API URL and no DII_NATIVE_SIGNER service binding. This is a source change; it does not by itself update the deployed Cloudflare Worker.

The existing AWS KMS signer deployment workflow was configured to run on pushes to main when its handler directory changed. That automatic workflow was unintentionally triggered by the merge. The AWS CloudFormation stack update completed on 2026-12-22 and the only resource shown as updated in the stack events was the existing SignerFunction Lambda. The workflow then successfully:
- verified the deployed signer API endpoint;
- checked KMS signer health and provider identity;
- discovered the active/verification public keys;
- performed and verified a synthetic Ed25519 signing operation.

The run completed successfully. This qualifies the standalone AWS KMS signer endpoint's health, key discovery and synthetic signing path. It does not qualify the Cloudflare-to-KMS route, MAS mTLS, MAS request/response signatures, tenant/subject evidence, the eight DII profiles or production identity registration. The synthetic KMS signing operation may incur a small non-zero KMS request charge; it is not evidence of USD 0.00.

DII PR #373 has since merged and removed the automatic push trigger. The KMS signer deployment workflow is now manual-dispatch only and the deploy job requires the explicit confirm_production_deploy boolean to be true, in addition to the existing protected dii-production-release environment. No further deployment was initiated.

A fresh read-only Cloudflare settings check after PR #372 confirmed that the deployed metadusk-dii-signer Worker still has the DII_NATIVE_SIGNER service binding to metadusk-dii-signer-canary, has no DII_KMS_SIGNER_URL variable and has not been redeployed. The deployed canary still has the MDI_SIGNING_KEYS_JSON secret binding. Therefore the active Cloudflare route still uses the legacy Worker-held JWK path until a separately approved Cloudflare Worker deployment. Do not claim that the live DII edge signing path has switched to KMS.

## 9. Current signer disposition

- **AWS KMS signer endpoint:** deployed and smoke-tested successfully for health, key discovery and one synthetic signature.
- **DII Cloudflare Worker source:** KMS proxy implementation merged and CI-verified.
- **DII Cloudflare Worker deployment:** not performed; live Worker remains on the old native/canary binding.
- **MAS–DII HTTP message-signature trust:** replay protection is now mandatory in MAS source and has a durable PostgreSQL adapter (MAS #44/#45). The complete transport is still not live-qualified. The standalone token signer result does not qualify RFC 9421 request/response signatures, actual mTLS peer identity, or the MAS transport key registry.
- **Cost:** strict USD 0.00 remains unproven and is contradicted by non-zero account-wide AWS gross usage. Cloudflare billing remains unknown because billing:read is not granted.


## 10. MAS evidence-verifier code now merged

MAS PR #36 is merged. Subsequent MAS PRs #43–#45 add the evidence KMS binding registry, mandatory signed-response replay enforcement, and the durable PostgreSQL replay adapter. These are source/CI changes, not live provider qualification. PR #36 adds:
- a signed Ed25519 verifier for tenant-to-organisation and MAS-subject-to-DII-principal/service-identity evidence;
- exact tenant, authority, organisation, actor, subject and evidence-reference matching;
- a read-only PostgreSQL evidence repository and schema for MAS-owned binding/link evidence;
- synthetic PostgreSQL integration tests for signature verification and revocation.

This closes a code-level gap but not the production authority gap. The evidence tables have no production records, the issuer/revocation administration workflow is not implemented, no independent MAS signing-key registry is connected, and DII does not load a live operator module backed by the MAS repository. CI success is not live trust-root qualification.


## 11. Post-launch cost review disposition — 2026-12-22

The project owner has moved USD 0.00 cost verification out of the launch gate. The AWS usage and Cloudflare billing observations above remain factual evidence for post-launch financial review, not a reason to hold an otherwise qualified DII release. After launch, reconcile invoices, shared-resource allocation, usage drivers, recurring commitments, overages and cost controls. No infrastructure retirement, plan change or paid upgrade is authorized by this documentation change.
