# DII DynamoDB Provisioned zero-cost qualification

**Decision date:** 2026-12-18  
**Status:** Candidate design only — not selected, implemented, provisioned or approved for production.  
**Parent:** DII zero-cost infrastructure reassessment (2026-12-18).

## 1. Binding cost and authority constraints

The target remains **$0/month** for new DII infrastructure. This document does not authorize an AWS or Cloudflare resource, key, route, IAM policy, deployment, data migration or cutover.

- DII Identity Core remains database-free. Durable state, if qualified, is a separate DII-owned authority.
- DII owns identity, lifecycle, proofing decisions, organization relationships and authorization policy.
- MAS owns all authentication credentials, verifiers, factors, challenges, sessions, refresh/access tokens and token signing/JWKS.
- MIS remains storage/protocol metadata only. It is not a fallback identity authority or credential store.
- MTS remains database-free and transient.
- The superseded Durable Object SQLite state authority must not be revived.
- DII must not reuse MAS HMAC keys, Worker secrets or service credentials.
- If mandatory isolation, privacy, audit integrity, backup or recovery cannot be delivered at $0, launch remains blocked. Do not remove a security control to claim zero cost.

## 2. Existing state model to preserve

The current Aurora branch models ten tenant-owned relations:

1. tenant registry and lifecycle;
2. IAM-principal-to-tenant/client bindings and operation-set versions;
3. privileged tenant-binding control audit;
4. identity profile and lifecycle state;
5. registration idempotency reservations/results;
6. keyed identifier fingerprints;
7. append-only identity audit events;
8. organization relationships;
9. proofing decision references; and
10. privacy requests.

The current PostgreSQL design uses composite tenant keys, foreign keys, unique constraints, transaction boundaries, FORCE RLS policies and database-enforced append-only audit triggers. These guarantees are the conformance baseline, not implementation details that can be discarded during a storage migration.

## 3. DynamoDB Standard PROVISIONED candidate

### Fixed cost envelope

A possible candidate is one regional DynamoDB Standard table in **PROVISIONED** mode, fixed at no more than 25 RCU and 25 WCU, with no autoscaling, on-demand billing, global tables, PITR, paid backup, customer-managed KMS key or paid network dependency.

This is not a guarantee of zero cost. The applicable AWS free allowance, account age/eligibility, account-wide usage, table storage and all other usage must be checked in the actual account before deployment. Capacity exhaustion must fail closed or return a bounded retry response; it must never trigger a paid capacity mode.

### Proposed key families for qualification

Every item carries an immutable tenant identifier and a typed entity discriminator. The tenant value is derived from the authenticated principal binding inside the DII service; it is never accepted as an authorization fact merely because a request body supplied it.

| Existing relation / purpose | Candidate partition key | Candidate sort key |
|---|---|---|
| Tenant registry | TENANT#<tenant> | META |
| Principal/client binding | PRINCIPAL#<canonical-role-arn> | TENANT#<tenant>#CLIENT#<client> |
| Tenant control audit | TENANT#<tenant>#CONTROL_AUDIT | EVENT#<time>#<event-id> |
| Identity profile/lifecycle | TENANT#<tenant>#IDENTITY#<subject-ref> | PROFILE |
| Registration idempotency | TENANT#<tenant>#CLIENT#<client> | REGISTRATION#<request-ref> |
| Identifier uniqueness index | TENANT#<tenant>#IDENTIFIER#<type>#<fingerprint> | KEY_VERSION#<version> |
| Identity audit history | TENANT#<tenant>#AUDIT#<subject-ref> | EVENT#<time>#<event-id> |
| Organization relationship | TENANT#<tenant>#IDENTITY#<subject-ref> | ORG_REL#<relationship-id> |
| Proofing decision reference | TENANT#<tenant>#IDENTITY#<subject-ref> | PROOFING#<decision-id> |
| Privacy request | TENANT#<tenant>#IDENTITY#<subject-ref> | PRIVACY#<request-id> |

The table is a starting key design, not a final schema. It requires workload modelling for tenant-wide audit queries, identifier-key rotation, relationship listing, pagination, hot partitions and atomic uniqueness.

### Atomicity and idempotency requirements

- Registration must atomically reserve (tenant, client, request reference), create the identity, reserve every active identifier fingerprint, append the audit event and record the final result.
- An exact retry must return the original result without creating a second identity.
- Reusing a request reference with changed identity attributes must return a conflict without disclosing an existing subject.
- Identifier collisions must be atomic across concurrent requests and must not reveal another tenant's data.
- Profile/lifecycle, organization, proofing and privacy state mutations must use conditional version checks and append their audit event in the same transaction.
- Audit records must not be mutable through the runtime repository. Append-only behavior needs an independently enforced write path or an equivalent tamper-evident design; application convention alone is insufficient.
- Transaction item count, payload size and write-capacity multiplication must be modelled for every operation. The current MAS four-item transaction already demonstrates that transactional writes can consume materially more provisioned capacity than ordinary writes.

### Tenant-isolation replacement for PostgreSQL RLS

DynamoDB has no PostgreSQL-style row-level security. A partition-key convention alone is not an equivalent control.

A candidate must enforce all of the following:

1. Authenticate the AWS IAM caller at the Lambda Function URL boundary using AWS_IAM; unauthenticated NONE mode is prohibited.
2. Derive the canonical IAM role principal from trusted request authorizer context, never from caller-supplied JSON or headers.
3. Resolve an active server-provisioned (principal ARN, tenant, client, operation-set) binding before every operation.
4. Derive all DynamoDB keys from the verified context in one repository boundary. Callers cannot pass arbitrary partition keys.
5. Require tenant context as a typed, immutable capability passed from the authorization layer to repositories; reject a missing or mismatched context.
6. Use exact operation-set allow-lists and explicit versioning. New operations must not silently expand existing bindings.
7. Add adversarial tests for cross-tenant reads/writes, forged tenant/client values, role substitution, stale/suspended bindings, identifier collisions and transaction retries.
8. Ensure IAM permissions are limited to the exact table and required item operations; no administrative table access is exposed to the DII runtime.

This remains a substantial security redesign. Until independent review and adversarial conformance tests demonstrate that it is at least as strong as the current RLS boundary, DynamoDB is not approved.

## 4. Candidate request ingress

A public Lambda Function URL configured with **AWS_IAM** may avoid API Gateway's separate service charge. DII Identity Core could sign requests using its existing workload identity, and the Lambda authorizer context could supply the authenticated role principal for the binding check.

This is only a candidate. The implementation must verify the exact Function URL event shape, SigV4 behavior, request size/time limits, replay/idempotency handling, CORS policy (if any), abuse controls and IAM permissions. A Function URL configured with NONE authentication is explicitly prohibited. No URL or Lambda function is created by this document.

If AWS_IAM ingress or the required signing path cannot be operated within the zero-cost envelope, stop and record the blocker; do not substitute a public bearer URL or static AWS access key.

## 5. DII-owned HMAC custody candidate

The previous DII KMS HMAC design is blocked because customer-managed KMS keys are not compatible with the $0 target.

A separate DII-only Cloudflare Worker using encrypted Worker Secret bindings could be evaluated for registration request MACs and email identifier fingerprints. It must have:

- DII-only key versions and DII-only Cloudflare Access service authentication;
- distinct domain separators for registration request MACs and identifier fingerprints;
- historical-key lookup for exact idempotent retries and old fingerprint versions;
- controlled offline key generation, custody, rotation, retirement and recovery;
- no raw identity fields sent to the Worker when only a precomputed digest is required;
- bounded request size, fail-closed behavior and explicit free-quota exhaustion behavior.

MAS key material and MAS service credentials must never be shared with DII. No Worker, Access application, secret or token is created by this document. Free-plan quotas and account eligibility remain to be verified.

## 6. Cloudflare D1 comparison

D1 is another candidate, not an approved shortcut. It offers SQL semantics but is SQLite-based and does not provide PostgreSQL RLS. A D1 design still needs a trusted tenant-binding layer, atomic multi-entity writes, uniqueness guarantees, audit immutability, retention/deletion semantics and a recovery/export procedure.

D1 must be compared against DynamoDB using the same operation-level conformance suite and realistic data/traffic envelopes. The disallowed Durable Object SQLite authority is not an acceptable D1 precedent and must not be reused.

## 7. Mandatory backup, restore and privacy gate

**Backup and disaster recovery are currently release-blocking.**

No candidate may proceed to production without a verified $0 method that satisfies approved RPO/RTO, retention, restore testing, encryption, access control, regional failure and deletion requirements. Do not simply omit backups, weaken retention or claim an untested export is a recovery plan.

The qualification must cover:
- consistent point-in-time logical export without exposing raw proofing documents or credentials;
- integrity verification and tamper detection;
- encrypted storage and access separation;
- restore into an isolated environment and end-to-end identity/relationship/audit verification;
- tenant-scoped export and deletion workflows;
- deletion propagation to replicas, exports and retained backups under the approved retention policy;
- recovery of historical DII HMAC versions required to validate old idempotency references and identifier indexes.

If a compliant backup/restore mechanism requires paid storage or backup capacity, DII state authority remains unprovisioned until the owner changes the cost policy.

## 8. Required qualification sequence

1. Build an operation-by-operation conformance matrix from the existing handler and tests; do not translate SQL statements mechanically.
2. Produce a capacity worksheet for registration, identity lookup, identifier lookup, profile/lifecycle changes, organization relationships, proofing references, privacy requests and audit reads.
3. Prototype the DynamoDB key model with a local DynamoDB-compatible test harness only; no AWS endpoint or resource.
4. Implement tenant-binding and repository ports behind fake adapters; run adversarial cross-tenant tests.
5. Prove atomic registration/idempotency, conditional updates, audit integrity and concurrent identifier uniqueness.
6. Compare D1 against the same tests and workload.
7. Complete backup/restore and privacy deletion qualification at $0.
8. Verify AWS and Cloudflare free-plan eligibility, quotas and account-wide usage.
9. Obtain independent security/privacy review and explicit owner approval before any deployment proposal.

## 9. Current decision

**No backend is selected.** DynamoDB PROVISIONED is the leading AWS candidate for a local qualification prototype, not a production architecture decision. D1 remains a comparison candidate. Aurora, API Gateway, VPC endpoints, customer-managed KMS and Secrets Manager remain blocked under the standing cost policy.

DII Identity Core remains database-free. The DII state authority remains unprovisioned. No production changes, IAM changes, Cloudflare configuration, secrets, keys, data migration, deployment or cutover are authorized or performed by this document.
