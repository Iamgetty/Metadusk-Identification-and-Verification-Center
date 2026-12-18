# ADR: Aurora PostgreSQL identity-state authority for standalone first-party DII

- **Status:** Historical owner-authorized architecture; provisioning is blocked by the newer 2026-12-18 zero-cost infrastructure policy. See [DII zero-cost infrastructure reassessment](../operations/DII-ZERO-COST-INFRASTRUCTURE-REASSESSMENT-2026-12-18.md).
- **Decision date:** 2026-12-17
- **Decision owner:** Project owner
- **Scope:** DII standalone + first-party identity authority only
- **Region:** AWS `eu-north-1`
- **Engine:** Amazon Aurora PostgreSQL-Compatible Edition, engine version `16.16`, Serverless v2
- **Supersedes:** The candidate-only database selection language in ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md

## 1. Decision

The owner has explicitly authorized Amazon Aurora PostgreSQL in `eu-north-1` as the durable transactional database for the separately operated Metadusk identity-state service serving **standalone + first-party DII only**.

The selected initial engine profile is Aurora PostgreSQL 16.16 Serverless v2. AWS RDS currently reports 16.16 and the `db.serverless` instance class as orderable in `eu-north-1`, with availability in `eu-north-1a`, `eu-north-1b` and `eu-north-1c`.

This selection does not change DII Identity Core into a database client. DII remains database-free and calls a separate state API. Only the state-service runtime and controlled migration job may connect to Aurora.

## 2. Verified existing AWS placement

Read-only AWS inspection on 2026-12-17 established:

- AWS account: `661406600284`.
- Region: `eu-north-1`.
- Existing DII VPC: `vpc-0f70c1ea3d369e288`, CIDR `10.82.0.0/16`.
- Existing private subnets: `subnet-07c038b441fa7ae4b` in `eu-north-1a` and `subnet-01156d5ea16f4b43c` in `eu-north-1b`.
- Existing DII EC2 runtime role: `MetaduskDIIProductionRuntimeRole`.
- Existing DII host security group egress already permits HTTPS to the established private VPC endpoint security group `sg-0a41562aa777c85b6`.
- No Aurora cluster currently exists in the account/region.
- The DII host and database are not to share TradeMate's VPC peer/database path. TradeMate RDS is explicitly excluded.

The CDK implementation must import these existing network resources without replacing, renaming or mutating the DII host, existing security groups, existing VPC endpoints or TradeMate resources. Any required new ingress/egress rule must be narrowly scoped and reviewed in the synthesized diff.

## 3. Target topology

```text
DII Identity Core (existing EC2 runtime)
  |  AWS SigV4, AWS_IAM, private API Gateway endpoint
  v
Private API Gateway REST API
  |
  v
State Authority Lambda (reserved concurrency; no VPC attachment)
  |  RDS Data API over AWS HTTPS endpoint; IAM authorization
  v
Aurora PostgreSQL 16.16 Serverless v2
  - database remains in private subnets
  - private DB subnet group across eu-north-1a / eu-north-1b
  - encrypted storage and automated backups / point-in-time recovery
  - tenant-aware composite keys and FORCE ROW LEVEL SECURITY
```

A separate migration/bootstrap function uses the cluster's managed master secret only for controlled schema and role migrations. The state API Lambda does not receive the master secret and has no DDL or role-management privilege. The DII runtime receives neither a database URL nor database credentials and has no database security-group path.

The private API is authenticated with AWS IAM. Its resource policy must require the DII production runtime role and the existing DII VPC. The dedicated execute-api VPC endpoint policy must restrict invocation to this API ARN. The endpoint uses endpoint-specific DNS with private DNS disabled, so it does not override execute-api DNS resolution for other workloads in the shared VPC; requests include the signed `x-apigw-api-id` header. The DII role receives only `execute-api:Invoke` on the exact API/stage/method/resource ARN. The Lambda has no VPC attachment and accesses Aurora only through RDS Data API; the cluster itself remains in the two private subnets. This avoids direct database networking and connection-pool management in the service runtime.

## 4. Database and runtime security baseline

- Aurora storage encryption enabled; use the AWS-managed RDS KMS key initially. A customer-managed key is not selected by this decision.
- RDS Data API uses the AWS HTTPS endpoint; TLS is provided by the AWS service endpoint. Any direct database connection used only by the migration/bootstrap path must require TLS with certificate verification enabled.
- RDS Data API is enabled for the Aurora cluster; the state Lambda invokes only the Data API over HTTPS with IAM permissions scoped to the exact cluster ARN.
- Master credentials are managed by RDS/Secrets Manager and available only to the migration/bootstrap function and tightly controlled break-glass operators.
- A distinct runtime database user and Secrets Manager secret are provisioned by the migration function. The state Lambda can retrieve only that runtime secret; it cannot read the master secret.
- Runtime DB role is not a table owner, has no `BYPASSRLS`, no DDL, no role administration and no migration grants.
- Enable and FORCE RLS on every tenant-owned table. Set tenant context transaction-locally after authenticating and resolving the caller's server-side tenant/client binding.
- Tenant ID and client ID in the request body are assertions only; the service derives the allowed binding from the authenticated AWS principal and controlled binding registry.
- Every tenant-owned primary/unique key and foreign key includes tenant scope.
- No SQL, table name, filter or generic key/value interface is accepted from DII.
- The state service stores no passwords, password verifiers, passkeys, MFA factors/secrets, authentication challenges, sessions, refresh tokens, access tokens, signing private keys, raw proofing documents, biometrics or raw MTS/provider payloads.
- No process-memory, MIS, customer database, KV, Durable Object, SQLite, object-store or alternate-store fallback.

## 5. Capacity and availability

Initial infrastructure code will expose explicit, reviewable parameters for Serverless v2 minimum/maximum ACUs, reader count, Lambda reserved concurrency, connection-pool maximum, backup retention, deletion protection and log retention. Defaults must be conservative and cost-visible.

The proposed first production sizing baseline is 0.5–4 ACUs per Aurora instance with a writer and one reader in separate AZs and Lambda reserved concurrency 10. RDS Data API manages database connections, so there is no application-side PostgreSQL connection pool. These are implementation defaults, not a claim that a cost estimate or RPO/RTO has been accepted. No live cluster may be provisioned until the generated regional cost estimate, capacity assumptions and expected monthly spend are reviewed.

Set deletion protection and retain the cluster on stack removal. Automated backups and point-in-time recovery must be enabled. Final RPO/RTO, backup retention beyond the initial 35-day proposal, restore objectives, regional recovery and failover runbooks remain explicit launch acceptance items.

## 6. Logical data contract

The physical schema must implement the approved logical relations from `DII-FIRST-PARTY-IDENTITY-STATE-LOGICAL-SCHEMA-SPECIFICATION.md`, including:

- controlled tenant registry and tenant/client/service-principal binding;
- tenant-scoped identity records and immutable subject references;
- atomic registration reservation/result unique on `(tenant_id, client_id, registration_request_ref)`;
- privacy-preserving identifier matching with a versioned keyed fingerprint, once key custody and canonicalization are finalized;
- append-only, privacy-minimized identity audit events;
- tenant-scoped organization relationships, proofing-decision references and privacy-request state.

The existing legacy DII schema must not be copied unchanged: it is globally scoped, lacks tenant RLS on first-party identity tables and mixes identity state with MAS-owned credentials, MFA and sessions.

No production registration operation may be enabled until canonicalization, request-digest key lifecycle, tenant/client binding provisioning, identifier matching, deletion/retention and audit semantics have approved versioned contracts and integration tests.

## 7. Implementation and launch gates

1. Build the separate state API, database schema/migrations, tenant isolation and IAM-authenticated DII client on a feature branch.
2. Add automated unit, migration, real-Aurora integration, concurrency, retry, tenant-isolation and failure-recovery tests.
3. Synthesize and review all infrastructure changes. No resource replacement, broad security-group changes, public DB access or DII DB credential exposure is acceptable.
4. Produce a regional cost estimate and capacity review before provisioning.
5. Provision only after an explicit deployment step; this ADR selects the product and region but does not itself authorize a live resource creation or production activation.
6. Complete independent security/privacy review, backup/restore exercise, incident response and operational acceptance.
7. Integrate the MAS v0.2 enrollment-intent workflow and verify exact retry, changed-content conflict and recovery across DII/MAS boundaries.
8. Keep MIS + first-party unqualified until a separate authority decision is made.

## 8. Scope exclusions

- No change to delegated customer identity or customer-owned database modes.
- No extension of this authority to MIS + first-party.
- No DII or MTS direct database access.
- No changes to MTS, MIS, TradeMate or their infrastructure.
- No production deployment, traffic cutover, provider activation or customer-data migration by this ADR alone.


## 9. Cost review reference

A preliminary compute-only model is maintained in [DII-AURORA-COST-ESTIMATE-2026-12-17.md](../operations/DII-AURORA-COST-ESTIMATE-2026-12-17.md). It estimates USD $102.20/month at the configured 0.5 ACU minimum for both instances and USD $817.60/month if both instances remained at 4 ACUs continuously, using the regional $0.14/ACU-hour reference. These figures exclude storage, I/O, backup, Data API, PrivateLink, Lambda, API Gateway, Secrets Manager and CloudWatch. A complete regional cost review remains mandatory before provisioning.
