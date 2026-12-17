# DII standalone first-party identity-state service — reference architecture

- **Status:** Design proposal; not selected or approved for implementation
- **Date:** 2026-12-17
- **Scope:** Standalone + first-party DII identity state only
- **Parent decision:** ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md
- **Candidate engine:** Aurora PostgreSQL for detailed qualification; not selected
- **Excluded profiles:** MIS + first-party (unresolved), delegated identity, customer-owned DB
- **Change class:** Documentation only

## 1. Purpose and authority boundary

This document advances the owner-approved architecture direction into a reviewable logical design. It does not select an AWS product, region, account, topology, service identity, network, API path, schema migration, key-management product or deployment.

Proposed call chain:

    DII Identity Core (stateless; identity policy and API)
             |
             | narrow, authenticated, versioned service contract
             v
    Metadusk Identity-State Service (durable transaction boundary)
             |
             | private database connection; credentials held only here
             v
    One selected transactional identity-state database

DII remains the logical identity authority and owns policy decisions. The service is the durable transactional state authority; it enforces tenant-scoped storage invariants and commits commands authorized by DII, but it is not a second identity provider and must not independently decide proofing, assurance or business authorization.

The service is not a general-purpose database proxy, customer metadata API, credential store or shared platform for MTS. It is scoped to standalone + first-party DII. The customer connects no database and does not operate the service.

Unchanged boundaries:

- MAS owns password verifiers, passkeys, MFA factors, authentication challenges, authentication sessions, refresh tokens, token issuance/signing/validation/revocation and JWKS.
- MIS stores only approved non-secret metadata/protocol state. MIS is not identity authority. MIS + first-party remains unresolved and unqualified.
- Delegated identity remains customer-authoritative.
- Customer-owned database mode remains customer-controlled.
- MTS remains database-free and transient.
- TradeMate is not a DII launch dependency.
- No fallback to memory, MIS, a customer database, KV/DO/R2, another database or another provider is allowed when this selected authority is unavailable.

## 2. Design principles and non-goals

1. **One durable authority for this profile.** Identity records, registration idempotency and identity audit events share one transactional database authority. No separate audit witness is presumed.
2. **No direct database access from DII.** DII has no database URL, driver, role or credentials for this service.
3. **Tenant isolation is structural.** Tenant identifiers participate in keys, foreign keys, unique constraints and every repository query; database row-level security (RLS) is defense in depth, not the only isolation control.
4. **Atomic outcomes.** Registration reservation, identity creation, durable result and corresponding audit event commit or roll back together.
5. **Retry-safe commands.** Stable request references and canonical content binding make retries deterministic across replicas and restarts.
6. **Privacy-minimized state.** Store only the minimum identity attributes and decision references needed for DII policy and lifecycle. No raw proofing evidence by default.
7. **Fail closed.** No stale cache or local state may authorize an identity operation after authority loss.
8. **No premature implementation assumptions.** The logical model below is not SQL, a migration, an endpoint specification or an authorization to build.

Non-goals: authentication, credential verification, MFA, session management, token issuance, raw document/biometric storage, generic key/value storage, customer-managed schema hosting, MTS evidence processing, and active-active multi-region writes.

## 3. Logical data model

Every tenant-owned relation has a non-null tenant_id. Tenant identity is derived from the authenticated service principal and DII's authorized client/tenant binding; a caller-supplied tenant value is never sufficient authority.

| Logical relation | Minimum purpose | Important invariants |
|---|---|---|
| tenant_registry | Service-side tenant namespace and lifecycle | Stable opaque tenant ID; provisioning and suspension are controlled operations, not tenant self-registration |
| identity | Canonical first-party identity record | Composite key (tenant_id, identity_id); opaque subject reference; status and monotonically increasing version; no password or MFA columns |
| registration_request | Durable idempotency reservation and result | Unique (tenant_id, client_id, request_ref); keyed content digest + digest-key version; terminal outcome and optional identity reference committed atomically |
| identity_identifier_index | Privacy-preserving duplicate detection for approved identifier types | Tenant-scoped keyed fingerprint; no plain unsalted hash of email, phone or other low-entropy PII; rotation and collision handling specified before implementation |
| identity_audit_event | Append-only identity lifecycle and registration history | Tenant-scoped event ID and sequence; identity/actor/correlation references; minimal event attributes; append-only runtime privileges |
| organization_relationship | Identity-to-organization membership and role references | Composite tenant-aware foreign keys; relationship lifecycle and authorization remain DII policy |
| proofing_decision_reference | Reference to a completed proofing/verification decision | Decision ID, provider/assurance reference and outcome metadata only; no raw document, biometric or provider payload |
| privacy_request | Export/deletion request workflow and completion evidence | Tenant-scoped request ID, purpose, state, timestamps and minimal completion evidence; no hidden retention bypass |

The exact attribute set, cardinalities, normalization rules, retention periods and deletion semantics require a privacy/data-classification review. The service must not import the legacy Identity Core schema unchanged: its first-party identity tables are globally scoped, lack tenant RLS and mix identity records with password hashes, sessions, OAuth state and MFA/recovery data.

### Key and relationship rules

- Tenant-owned primary and unique keys include tenant_id; foreign keys carry the same tenant key so cross-tenant references cannot be formed accidentally.
- Use opaque internal IDs. Do not use email, phone, government identifier or provider subject as a primary key or externally visible subject reference.
- A uniqueness requirement for a human identifier must be explicitly scoped (tenant-wide or another owner-approved scope) and implemented using a keyed, versioned fingerprint. Do not silently impose global email uniqueness across tenants.
- Store only the minimum normalized identifier needed to support the approved matching policy. If the clear normalized value is not needed after deriving a fingerprint, do not retain it.
- A digest or fingerprint key rotation plan must support old records during a bounded migration window without weakening uniqueness or allowing duplicate creation.
- Organization membership and proofing-decision references are identity-domain records, not authorization tokens or proofing evidence stores.

## 4. Tenant isolation and database role model

The preferred relational candidate should be qualified against the following layered controls.

### Application/service layer

- Authenticate the calling DII workload before resolving tenant context.
- Resolve the tenant and client from the authenticated service identity and an explicit server-side allow-list/binding. Never trust a request-body tenant_id or client_id as proof of tenancy.
- Authorize each operation for the bound tenant, client, subject and operation class before issuing a database command.
- Include tenant predicates in every read, update and delete, even where RLS is enabled.
- Use tenant-aware repository methods; do not expose arbitrary SQL, table names, filters or generic key/value methods to DII.
- Reject missing, malformed, ambiguous or mismatched tenant context before opening a transaction.

### PostgreSQL defense in depth (candidate requirements)

- Enable and FORCE RLS on every tenant-owned table.
- Define restrictive tenant policies for reads and writes; test both USING and WITH CHECK behavior.
- Runtime role is neither table owner nor superuser and has no BYPASSRLS, DDL, role-management or migration privileges.
- Use a distinct migration/owner role for controlled schema changes. Runtime service credentials never receive that role.
- Set transaction-local tenant context only after service authentication and authorization; clear it automatically at transaction end. Never rely on a pooled connection's session-level tenant setting.
- Avoid broad SECURITY DEFINER functions. Any exception requires narrowly scoped review of owner, search path, execute grants and tenant checks.
- Composite tenant-aware keys and foreign keys remain mandatory even with RLS.
- Connection pools must not leak tenant context between transactions. Tests must deliberately reuse the same pooled connection across different tenants.
- A database administrator or compromised service process may be able to bypass some database-level controls. Operational separation, privileged-access audit, key separation and incident response are part of the threat model; RLS is not a claim that database administrators are cryptographically unable to access data.

### Required isolation tests

- Tenant A cannot read, infer, update, delete, export or reference Tenant B records.
- A forged tenant ID in a request cannot change the tenant selected from the authenticated service binding.
- Cross-tenant foreign-key insertion and uniqueness collisions are rejected.
- Runtime role cannot disable RLS, alter policies, read unrestricted tables or assume the migration role.
- Pool reuse, transaction rollback, timeout and cancellation cannot retain tenant context.
- Background jobs, export/deletion workers and administrative tools apply the same tenant scoping and authorization.
- Tests include negative cases against the actual selected database engine and deployed role model, not only mocks.

## 5. Registration transaction and idempotency contract

The registration write boundary is one database transaction. It binds all of the following:

1. Authenticated tenant and client binding.
2. Stable caller-generated registrationRequestRef.
3. Versioned canonicalization of the approved registration fields.
4. A keyed content digest and digest-key version.
5. Duplicate-identity check under the approved tenant matching policy.
6. Identity record creation (or the explicitly defined duplicate outcome).
7. Durable registration result/reference.
8. Corresponding privacy-minimized identity audit event.

The unique reservation key is (tenant_id, client_id, registration_request_ref). The database unique constraint is the concurrency arbiter; an application-level “check then insert” without a constraint is insufficient.

### Required outcomes

| Situation | Required behavior |
|---|---|
| First valid request | Exactly one reservation, identity outcome and audit event commit atomically |
| Same reference + same canonical content | Return the same stable result/reference; do not create another identity or audit duplicate registration |
| Same reference + changed canonical content | Conflict; do not disclose the prior identity reference or content |
| Concurrent same-reference requests | One winner; all equivalent retries converge on the committed result |
| Concurrent duplicate human identifiers | At most one outcome permitted by the approved matching policy; no duplicate identity from a race |
| Process crash before commit | No partial identity, reservation or audit event remains |
| Process crash after commit but before response | Retry returns the committed result |
| Database timeout with unknown commit outcome | Caller retries with the same reference; service resolves from durable reservation, never invents a new reference |
| Authority unavailable | Fail closed; do not issue an identity result or switch authorities |

### Transaction mechanics to qualify

A relational implementation should use a unique constraint for the reservation key and a transaction that locks or conditionally creates the reservation before identity creation. The exact isolation level and SQL pattern must be selected through concurrency testing. If serializable transactions are used, serialization failures and deadlocks require bounded, jittered retries of the whole transaction using the same stable request reference. Unique-constraint conflicts must be interpreted by reading the winning reservation inside a new authorized transaction, then comparing the stored keyed digest.

The canonicalization format must be versioned and deterministic. It must define field inclusion, Unicode normalization, whitespace, case rules, null/absent distinction, arrays/order, numeric representation and schema version. Do not hash raw JSON bytes if semantically identical requests can serialize differently. Do not store plain unsalted hashes of low-entropy PII. Use a keyed digest (for example, HMAC) with key ID/version metadata; key custody, rotation, compromise and historical verification remain open design gates.

Duplicate detection must not become an account-enumeration oracle. DII's external response should be generic where disclosure would reveal whether an identity exists. Internal service results may distinguish outcomes only within the authenticated DII boundary and must not expose an existing subject reference on a changed-content conflict.

## 6. Lifecycle, versioning and audit integrity

DII decides whether a requested lifecycle transition is authorized. The state service provides conditional durable state transitions:

- Every identity has a monotonically increasing version.
- A transition includes an expected version or equivalent compare-and-set precondition.
- The service commits the new status, version and audit event in one transaction.
- Concurrent stale updates fail with a conflict and require DII to reload/re-authorize.
- Revocation is durable and immediately affects subsequent DII decisions; no long-lived cache may extend an active state beyond the documented consistency bound.
- Recovery is an identity lifecycle workflow only. Authentication recovery factors and challenges remain MAS-owned.
- Deletion and retention exceptions must be explicit, tenant-scoped and auditable. A legal/retention hold cannot become an undocumented indefinite retention mechanism.

### Audit event model

Identity audit events should record actor/service reference, tenant, subject reference, event type, outcome, event time, correlation reference, identity version and only the minimal change metadata needed for accountability. Exclude passwords, tokens, session IDs, MFA secrets, raw identifiers, raw proofing evidence, request bodies, provider payloads and cryptographic private material.

Runtime permissions should allow append and tenant-scoped read but not update/delete of committed events. Corrections are new events, not edits. Consider a per-tenant or per-identity hash-linked sequence with a canonical event encoding and a separately controlled signing key. This is a tamper-evidence control, not a claim of immutability against a database superuser or an administrator who controls both data and keys.

Do not introduce a separate audit database, S3 witness or checkpoint service by default. Evaluate whether append-only privileges, independent backup custody, control-plane audit, key custody and restore verification meet the threat model. A second witness is a new state authority and requires a separate explicit owner decision if an independent reviewer demonstrates it is necessary.

Open audit decisions: hash-chain scope, signing/checkpoint frequency, key custody and rotation, event retention, deletion/redaction model, independent verification cadence and evidence export format.

## 7. DII–MAS boundary and enrollment saga

This state service stores no MAS credential or authentication state. It cannot atomically commit a MAS credential repository because the two services have separate authorities and no distributed transaction is assumed.

The ADR's proposed MAS enrollment sequence (durable MAS intent → DII pending identity → MAS credential commit → DII activation → MAS completion) is a protocol proposal only. The current DII–MAS v0.1 contract does not define pending/active semantics or a completion operation. Do not implement these states or invent endpoints under v0.1.

Before implementation, a separately approved protocol revision must define:
- stable enrollment reference and canonical digest ownership;
- which service is authoritative for each saga state;
- exact idempotency and retry semantics for every transition;
- pending identity visibility and non-authenticatable behavior;
- credential commit atomicity within MAS's own durable repository;
- activation authorization and replay protection;
- crash recovery/reconciliation at every boundary;
- cancellation/expiry and ambiguous network failure behavior;
- privacy-minimized cross-service audit correlation;
- how revocation/disablement propagates without distributed transaction assumptions.

Never compensate an ambiguous timeout by deleting a potentially committed identity or credential. Reconcile using the stable enrollment reference. MAS credential repository persistence remains unselected/unqualified.

## 8. Service API shape and failure semantics

The state service should expose a small versioned command/query contract. This is a logical capability list, not endpoint names or an approved API specification.

| Capability | DII intent | State-service guarantee |
|---|---|---|
| Reserve first-party registration | Submit tenant/client/request reference and canonical registration attributes | Atomic idempotent result, duplicate handling and audit commit |
| Read registration outcome | Recover a prior result after retry/timeout | Tenant-authorized exact result only |
| Read identity state | Load status/version and approved identity attributes | Tenant-scoped, consistent read |
| Apply lifecycle transition | Change status under DII's prior policy decision | Compare-and-set, audit in same transaction |
| Record organization relationship | Persist an authorized membership/relationship change | Tenant-safe composite references and audit |
| Record proofing decision reference | Persist a decision result/reference | No raw evidence or provider payload |
| Export/delete identity data | Execute an approved privacy workflow | Tenant-scoped workflow, retention and completion evidence |

No generic SQL, arbitrary object store, unrestricted search, bulk cross-tenant query or credential operation is exposed.

### Failure contract

- Authentication, tenant resolution and authorization failures are rejected before state access.
- Invalid schema/version, stale identity version, changed-content idempotency reuse and uniqueness conflicts have distinct internal error classes; public DII responses are privacy-safe.
- Timeouts and transport failures are treated as unknown outcome, not proof of rollback. Retry with the same stable request reference.
- Database unavailability, failover, exhausted retry budget or inconsistent tenant binding returns an unavailable/fail-closed result. Do not issue success from a cache.
- Health/readiness distinguishes process liveness from authority readiness. A live process with an unavailable or misbound database is not ready for stateful traffic.
- Observability records operation class, tenant-safe opaque correlation, latency, retry count and error class. Do not log raw registration bodies, identifiers, credentials, tokens, digest keys or SQL parameter values containing PII.

Service-to-service authentication, mTLS trust roots, message-signature profile, service identity names, replay/freshness policy and key custody require their own reviewed service-channel decision. The approved MAS–DII Ed25519 prototype does not automatically authorize trust roots or production keys for this new service.

## 9. Privacy, encryption and key custody

Before schema selection, classify every attribute and document purpose, lawful basis, retention, residency, export and deletion behavior. Default to data minimization.

- Encrypt network traffic with verified peer identity; encrypt database storage and backups at rest.
- Separate key purposes: service authentication/signing, keyed identifier fingerprints, canonical request digests, database encryption and backup encryption must not share one undifferentiated key.
- Keep key material outside source control, images, logs and the DII process. Define owner, access boundary, rotation, revocation, recovery and incident procedures for every key.
- Do not store raw government-ID images, biometrics, proofing documents, provider payloads, passwords, passkeys, MFA factors, recovery codes, access/refresh tokens or private signing keys.
- Minimize direct identifiers and use keyed fingerprints only where matching is necessary and approved.
- Define subject export and deletion semantics, including backups, replicas, audit events, legal holds and downstream MAS references. Do not promise immediate erasure from immutable backups unless the actual backup lifecycle supports it.
- A deletion tombstone may be needed to prevent accidental recreation or preserve a minimal legal/audit record; its fields, purpose and retention must be approved by privacy counsel and the owner.

No encryption/KMS/HSM product, key algorithm for these data purposes, retention period or residency region is selected here.

## 10. Availability, backup, restore and disaster recovery

The selected engine must be qualified for a single authoritative write history. Multi-region replicas or global read scaling do not imply active-active writes or globally atomic registration.

Required design and evidence before production:

1. Define service availability target, RPO and RTO from product requirements; none is assumed in this document.
2. Define backup frequency, retention, encryption, account/control-plane separation, restore authorization and deletion propagation.
3. Enable point-in-time recovery only after retention and cost are approved.
4. Define failover detection, writer endpoint behavior, connection-pool reset, in-flight transaction handling and retry semantics.
5. Demonstrate restore into an isolated environment, verify schema/invariants, tenant isolation, audit continuity and registration idempotency, then document cutover/rollback.
6. Run recurring restore drills and disaster-recovery exercises with recorded evidence and owners.
7. Define regional outage behavior. If no safe writer is available, fail closed; do not accept writes in a second region without a separately approved consistency model.
8. Define backup deletion/expiry and legal hold behavior, including how deleted subjects are treated after a point-in-time restore.
9. Monitor backup completion, restore points, replication lag, failover health, storage capacity and transaction errors without logging identity payloads.

Aurora PostgreSQL is the first candidate to validate; RDS PostgreSQL remains the relational alternative. Engine-specific failover, backup/PITR, cross-region recovery, connection behavior, RLS support and cost must be demonstrated against the exact selected configuration. No region, cluster topology, capacity, service tier or spend envelope is chosen.

## 11. Operational separation and incident response

The service should have a distinct operational owner, deployment lifecycle, database roles and secret boundary from DII Identity Core. The exact account and network boundary remain undecided.

Minimum controls to design and independently review:

- separate runtime and migration identities;
- least-privilege service-to-database network path;
- no public database endpoint unless a reviewed requirement proves it unavoidable;
- privileged access approval, time-bounded elevation and immutable control-plane audit;
- rotation and emergency revocation for service credentials and cryptographic keys;
- tested incident playbooks for tenant-isolation breach, key compromise, data corruption, ransomware, accidental deletion, region loss and MAS/DII protocol desynchronization;
- privacy-safe telemetry, alerting, capacity and cost monitoring;
- documented data controller/processor responsibilities, support access and breach notification process.

Do not assume the current shared non-production DII/MTS backend is an approved production topology for this service.

## 12. Candidate qualification matrix

| Dimension | Aurora PostgreSQL | RDS PostgreSQL | DynamoDB challenger |
|---|---|---|---|
| Relational constraints and joins | Native PostgreSQL fit | Native PostgreSQL fit | Requires deliberate access-pattern redesign |
| Tenant RLS | Available; policies and role model must be proven | Available; policies and role model must be proven | No PostgreSQL RLS; prove equivalent tenant isolation |
| Atomic identity + reservation + audit | Natural multi-row transaction fit; prove contention behavior | Natural multi-row transaction fit; prove contention behavior | Transaction limits and conditional-write design must be proven |
| Existing schema/test familiarity | Strongest alignment, but legacy schema must not be reused | Strong alignment | Lower alignment |
| Multi-region writes | Do not assume active-active identity writes | Depends on selected topology; prove consistency | Global-table transaction semantics require careful regional design |
| Operational/cost fit | Workload and configuration dependent | Workload and configuration dependent | Workload and access-pattern dependent |
| Disposition | First candidate for detailed qualification, not selected | Direct relational alternative | Retain only as deliberate challenger |

The engine decision requires measured request volume, identity count, read/write mix, retention, latency goals, residency, availability, RPO/RTO, backup window, expected growth, operational staffing and a cost envelope. Do not produce a production cost estimate from hypothetical traffic.

## 13. Qualification gates and unresolved decisions

The design is not implementation-ready until all of the following are closed:

- [ ] Owner selects the service ownership/operating model and database engine in a final ADR.
- [ ] Data classification, tenant model, identifier matching scope and privacy/legal review completed.
- [ ] Logical schema and migration ownership reviewed; legacy DII schema explicitly excluded.
- [ ] RLS, composite constraints, runtime/migration roles and cross-tenant tests proven against the selected engine.
- [ ] Canonicalization, keyed digest, fingerprint rotation and exact idempotency outcomes specified.
- [ ] Atomic registration, duplicate races, concurrency, crash-before/after-commit and ambiguous-timeout tests pass.
- [ ] Lifecycle/revocation consistency, recovery, export and deletion semantics approved.
- [ ] Append-only audit and tamper-evidence model independently reviewed; no second witness added without explicit decision.
- [ ] DII-to-state-service authentication, replay/freshness, trust roots and key lifecycle selected and reviewed.
- [ ] DII–MAS enrollment protocol revision and MAS durable credential repository are separately approved and qualified.
- [ ] Backup/PITR, restore drills, RPO/RTO, failover, regional recovery and incident response are demonstrated.
- [ ] Standalone first-party conformance runner exercises the real service and proves the full parity contract.
- [ ] Independent security review completed and findings addressed.
- [ ] Separate explicit owner approval obtained before infrastructure provisioning, implementation or production activation.

The MIS + first-party profile remains unresolved and is not covered by this design. All six storage/authority profiles remain unqualified until their own evidence is complete.

## 14. Decision log

- **2026-12-17:** Owner approved in principle a separately operated Metadusk durable identity-state service for standalone + first-party only. This document elaborates that direction but does not extend its scope.
- **2026-12-17:** Aurora PostgreSQL retained as the leading candidate for detailed qualification; no engine or service selected.
- **Pending:** Owner selection of operating model and engine, after security/privacy/operations/cost review.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. The selected implementation uses private Aurora subnets and a private IAM-authenticated API Gateway endpoint; the state Lambda accesses Aurora through RDS Data API. DII Identity Core remains database-free and has no database credentials or direct database connection. The detailed selected topology and security baseline are in [ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This selection does not finalize the DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment intent persistence, privacy/retention, or operational recovery contracts. It does not qualify production use, authorize live provisioning or deployment, extend the service to MIS + first-party, or change MAS/MIS/MTS ownership. The new service implementation is under review in feature branch `feat/dii-aurora-identity-state-authority`; all runtime and infrastructure changes remain subject to exact-head CI, independent security/privacy review and deployment gates.
