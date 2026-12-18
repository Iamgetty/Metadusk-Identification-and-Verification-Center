# DII DynamoDB operation conformance matrix

**Status:** Qualification work product; candidate-only.  
**Source:** Existing DII identity-state authority handler and schema at PR #280 head 391d34115acf3793c46e34222b07501d6c9c3f69.  
**Purpose:** Prevent a storage rewrite from omitting behavior currently implemented in the PostgreSQL/RLS branch.

## 1. Operation inventory

The current handler exposes healthCheck plus fourteen state operations. Every non-health operation must first authenticate the AWS IAM principal, resolve its active server-provisioned tenant/client binding, enforce the binding's operation-set version and derive tenant context before accessing tenant-owned state.

| Operation | Access | Existing behavior that must survive | Candidate DynamoDB atomicity / index requirement |
|---|---|---|---|
| healthCheck | Readiness | Confirms the state schema is ready and reports contract/schema versions. | Read a schema/config marker; must not disclose tenant data. |
| registerIdentity | Write | Idempotent reservation; v0.2 DII normalization and request MAC; identity creation; identifier uniqueness across retained fingerprint versions; audit event; completed result. Exact retry returns original result; changed payload conflicts. | One atomic transaction for reservation, identity, all fingerprint uniqueness items, audit append and final result. Dynamic fingerprint-version count must fit transaction limits. |
| getIdentity | Read | Tenant-scoped identity/profile/lifecycle lookup. | Point read by verified tenant + identity key. |
| getIdentityByIdentifier | Read | DII normalizes email and searches fingerprints for every retained identifier key version. | Exact tenant/type/fingerprint-version lookup; all retained versions must be checked without revealing cross-tenant existence. |
| updateIdentityProfile | Write | Version check; rejects closed identities; replaces profile; removes old email indexes; inserts all new fingerprint versions; appends audit event. | Conditional identity version update plus atomic deletion of old index items, insertion of new unique index items and audit append. |
| setIdentityStatus | Write | Enforces lifecycle transition graph and expected identity version; appends audit event. | Conditional identity update plus audit append in one transaction. |
| createOrganizationRelationship | Write | Creates active relationship; unique relationship ID and unique identity/organization pair; exact retry returns existing result; appends audit event. | Conditional relationship item plus a separate unique identity/organization index item and audit append. Both uniqueness dimensions must be atomic. |
| listOrganizationRelationships | Read | Lists all relationships for an identity in creation order. | Query a subject-scoped relationship partition with stable pagination and deterministic ordering. |
| setOrganizationRelationshipState | Write | Enforces transition graph and expected relationship version; appends audit event. | Conditional relationship update plus audit append in one transaction. |
| recordProofingDecision | Write | Unique decision ID and provider/decision reference; exact retry accepted; changed reuse conflicts; closed identity rejected; appends audit event. | Conditional decision item plus provider/decision uniqueness item and audit append atomically. |
| listProofingDecisions | Read | Lists decisions for an identity ordered by decision time descending. | Subject-scoped query, stable pagination, descending time order. |
| createPrivacyRequest | Write | Idempotent request ID; validates identity and request type; closed-identity restriction; appends audit event. | Conditional request item plus audit append in one transaction. |
| getPrivacyRequest | Read | Tenant-scoped privacy request lookup including state/version/completion metadata. | Point read by verified tenant + privacy request key. |
| setPrivacyRequestState | Write | Enforces state transition graph and expected version; deletion cannot be marked complete until a separate erasure operation exists; appends audit event. | Conditional request update plus audit append in one transaction. Preserve deletion blocker. |
| readAuditHistory | Read | Tenant-wide ordered event sequence, after-sequence cursor and bounded page size. | Requires a tenant-wide ordered audit index/stream and a safe sequence/cursor strategy. A subject-only audit partition is insufficient. |

## 2. Required transaction manifests

The following manifests are logical minimums; they are not yet an approved DynamoDB schema.

### Registration

A registration transaction must atomically:

1. conditionally create the idempotency reservation;
2. conditionally create the identity profile/lifecycle item;
3. conditionally reserve one unique identifier-index item per active DII fingerprint key version;
4. append one immutable audit event; and
5. transition the reservation to its completed result.

A failed identifier uniqueness condition must roll back the entire transaction. A retry must read the reservation consistently, recompute the request MAC under its recorded historical DII key version, and return the same result only for an exact request. No existing subject reference may be returned on changed-content conflict.

### Profile update

A profile update must condition on the expected identity version and active/non-closed lifecycle, replace the identity item, delete the old identifier-index items, create every new unique fingerprint item and append the audit event atomically. A uniqueness conflict must leave the old profile and all old indexes intact.

### Lifecycle, relationship, proofing and privacy mutations

Each mutation must use a conditional version/state transition and append its audit event in the same transaction. Create operations with natural-key uniqueness need dedicated uniqueness items. An exact retry must be distinguishable from a conflicting reuse without disclosing another tenant's data.

## 3. Important gaps discovered in the initial candidate key sketch

The first DII DynamoDB candidate document is not a final key design. This matrix records issues that must be resolved before any adapter is written:

- The current audit API is tenant-wide and sequence-based. A subject-scoped audit partition alone cannot implement it. A tenant-wide ordered stream, pagination cursor, concurrency-safe sequence allocation and hot-partition model are required.
- Registration and profile update can touch a variable number of identifier fingerprint versions. Transaction action counts and 4 MB limits must be measured against the maximum supported historical-key window.
- Organization relationships have two uniqueness dimensions: relationship ID and (tenant, identity, organization). Both need atomic unique-key reservations.
- Proofing decisions have two uniqueness dimensions: decision ID and (tenant, provider, provider decision reference).
- Identifier key rotation must preserve old fingerprints until all relevant identities have been reindexed or old versions can safely be retired. No key version may be dropped just to fit capacity.
- The existing PostgreSQL transaction provides atomicity across related records. A DynamoDB rewrite must not split those writes into eventual, best-effort or asynchronous updates.
- The existing database triggers make audit rows immutable. A DynamoDB implementation needs a credible enforcement boundary and independent tamper-evidence; IAM/application conventions alone do not reproduce a database trigger.
- The current privacy state machine explicitly blocks completing a deletion request without an identity erasure operation. This limitation must remain visible and fail closed until erasure semantics and retention rules are approved.

## 4. Tenant isolation and IAM binding requirements

The SQL handler derives a stable IAM role principal from AWS request authorizer context, then checks an active tenant/client binding and operation-set allow-list inside the transaction. The DynamoDB candidate must preserve this order.

- Never trust tenantId, clientId, principalArn, partition keys or operation-set versions supplied by a request body.
- Derive the principal only from the authenticated AWS_IAM request context.
- Resolve active binding and tenant lifecycle before the requested operation.
- Derive every storage key from the verified tenant context in the repository; expose no raw-key query API to operation handlers.
- Use condition expressions on every tenant-owned write, including tenant and entity type where applicable.
- Test attempts to substitute tenant, client, role, operation set, subject, identity ID and index keys.
- Treat an unavailable binding lookup, malformed authorizer context or DynamoDB capacity error as denial/unavailable; never fall back to permissive local state.

DynamoDB does not provide PostgreSQL FORCE RLS. This replacement is not approved until adversarial cross-tenant tests and independent review demonstrate equivalent isolation for all fourteen operations.

## 5. Test matrix required before a candidate adapter is accepted

| Test area | Required cases |
|---|---|
| Tenant isolation | Cross-tenant reads/writes, forged tenant/client values, wrong principal, suspended/expired binding, wrong operation set, missing tenant context. |
| Registration | Concurrent same-reference reservation, exact retry, changed-content conflict, duplicate email, fingerprint collision, historical key version, interrupted transaction. |
| Profile update | Stale version, closed identity, old-index deletion, new-index collision, rollback preserving prior profile and indexes. |
| Lifecycle | Every allowed and forbidden transition, concurrent expected-version updates, audit atomicity. |
| Organization | Duplicate relationship ID, duplicate identity/organization pair, exact retry, conflicting retry, state transition and listing pagination. |
| Proofing | Duplicate decision ID, duplicate provider/decision reference, exact retry, conflicting retry, closed identity, ordering. |
| Privacy | Request idempotency, every state transition, deletion completion rejection, audit atomicity, export/rectification/deletion retention rules. |
| Audit | Append-only enforcement, tenant-wide ordering, cursor stability under concurrent appends, tamper detection, bounded pagination. |
| Capacity | Worst-case transaction size, maximum retained key versions, throttling, capacity exhaustion, concurrency, no paid-mode fallback. |
| Recovery | Consistent export, integrity validation, restore, key-version recovery, tenant-scoped deletion and retention. |

## 6. Acceptance decision

No DynamoDB repository adapter, production route or backend cutover is authorized by this matrix. It is a qualification checklist only. The next implementation step, if continued, is a local-only prototype of tenant-binding and the registration transaction with adversarial tests. Backup/restore at $0 and audit-stream design remain release blockers.
