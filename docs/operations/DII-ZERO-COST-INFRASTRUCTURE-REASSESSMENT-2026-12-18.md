# DII zero-cost infrastructure reassessment

**Decision date:** 2026-12-18  
**Owner direction:** No new paid infrastructure services or paid capacity modes going forward. Target $0 monthly infrastructure cost.  
**Status:** Binding cost-policy update; DII deployment is on hold pending a zero-cost architecture review.

## 1. Policy supersession

The owner's newer zero-cost infrastructure direction supersedes earlier approvals to provision paid infrastructure. Previous architecture approvals remain historical design decisions, not current deployment authorization. Do not create or deploy Aurora, API Gateway, VPC endpoints, customer-managed KMS keys, Secrets Manager resources or other billable infrastructure for DII under the previous design.

If DII's security, privacy, durability or availability requirements cannot be met within free services and free allowances, record the requirement as a launch blocker and request a new owner decision. Do not silently introduce a paid component and do not weaken security controls to claim a free architecture.

## 2. Existing DII plan that is now blocked

PR #280 contains an Aurora PostgreSQL 16.16 Serverless v2 state-authority foundation for standalone + first-party DII. The existing cost estimate in `DII-AURORA-COST-ESTIMATE-2026-12-17.md` records a compute-only minimum of **$102.20/month** for a writer and reader at 0.5 ACU each in eu-north-1, before storage, I/O, backups, Data API, private API Gateway, VPC endpoint, Lambda, Secrets Manager, logs and transfer.

The same implementation also includes or anticipates other potentially billable components:
- Aurora Serverless v2 cluster, storage, I/O and backup retention.
- Private API Gateway REST API and execute-api VPC interface endpoint.
- Customer-managed KMS HMAC keys. AWS KMS pricing lists a $1/month key-storage charge per customer-managed key, before usage.
- Secrets Manager, CloudWatch ingestion/retention, Lambda and network transfer.

These are not compatible with the current $0 target. The Aurora CDK foundation, KMS provider and related docs may remain in the unmerged branch for traceability, but they must not be provisioned or activated.

## 3. Architecture boundaries that remain unchanged

- DII Identity Core remains database-free.
- DII remains the authority for identity, lifecycle, proofing decisions and authorization policy.
- MAS remains the authority for credentials, password verifiers, passkeys, MFA, challenges, sessions, refresh tokens, access tokens and token/JWKS functions.
- MIS remains metadata/protocol storage only; it is not an identity provider, IAM system, credential vault or proofing engine.
- MTS remains database-free and transient; do not introduce identity-state persistence into MTS.
- The disallowed/superseded Cloudflare Durable Object SQLite state authority must not be revived or reused.
- The MAS Cloudflare Worker key-binding design is a separate MAS-owned boundary. DII must not reuse MAS keys, secrets or service credentials.

## 4. Free architecture candidates to qualify (not yet selected)

### AWS Lambda + DynamoDB Provisioned Capacity

Potential fit for DII state operations:
- Lambda within its applicable always-free request and compute allowances.
- DynamoDB Standard table in PROVISIONED mode, constrained to 25 RCU / 25 WCU and the applicable free storage allowance.
- Tenant-scoped partition keys, conditional writes and transactions replace some relational constraints.
- No On-Demand capacity, autoscaling, global tables, paid PITR, paid backups or customer-managed KMS keys.

Qualification gaps:
- DynamoDB does not provide PostgreSQL row-level security. Tenant isolation must be redesigned around authenticated tenant binding, key construction, strict repository ports, IAM scoping and adversarial cross-tenant tests.
- Existing SQL schema, FORCE RLS policies and relational transaction patterns cannot be translated mechanically.
- Four-item transactional operations consume twice the capacity per item and may sharply constrain throughput.
- Free backup and disaster-recovery options may not meet DII's required RPO/RTO. If adequate backup/restore cannot be achieved at $0, production launch remains blocked rather than omitting recovery.
- Free-tier eligibility and actual account usage must be verified.

### Cloudflare D1 + Workers Free

Potential fit for low-volume edge state operations:
- D1 free-plan quotas include bounded rows read/written and storage.
- Workers Free has a bounded daily request quota and 10 ms CPU per request.
- D1 is a separate service from Durable Object SQLite; however, D1 is SQLite-based and does not provide PostgreSQL RLS.
- Tenant isolation, transaction limits, backup/export, durability, data residency and 10 ms execution constraints require a complete security/conformance review.
- Do not treat D1 as approved merely because it is free; do not revive the disallowed Durable Object state authority.

### Cloudflare Worker Secret bindings for DII HMAC

A free-tier Worker Secret-based DII MAC authority may replace customer-managed KMS HMAC keys, but it must be separate from MAS:
- DII-specific secret versions and DII-only Access service token.
- Domain-separated DII request and identifier fingerprint purposes.
- Historical key retention and exact retry behavior.
- DII Worker must never receive MAS key material and MAS must never receive DII keys.
- Worker Free quotas and the lack of a paid-plan SLA must be acceptable.
- No Worker, secret, Access application or token is created by this document.

## 5. Required next design work

1. Re-open the DII state-authority decision as a zero-cost qualification exercise, not as a deployment task.
2. Inventory every resource in PR #280 CDK and classify it as free, conditionally free, paid, or unknown using current official pricing.
3. Compare DynamoDB Provisioned and Cloudflare D1 against the approved DII conformance specification: atomic registration, tenant isolation, identity lookup, profile/lifecycle state, audit integrity, privacy deletion, concurrency, retention, backup/restore and recovery.
4. Qualify a DII-owned free-tier HMAC key custody option without using customer-managed KMS keys or MAS secrets.
5. Produce an explicit monthly-cost ceiling of $0 and quota/fail-closed behavior for every component.
6. If no free design satisfies mandatory security, privacy, backup and recovery requirements, keep DII state authority unprovisioned and report the blocker.

## 6. Explicit non-actions

No Aurora cluster, API Gateway, VPC endpoint, KMS key, secret, database, Worker, D1 database, DynamoDB table, IAM change, production route, data migration, deployment or cutover is authorized or performed by this reassessment. PR #280 remains unmerged. Its previous Aurora/KMS architecture must not be treated as a current provisioning plan.
