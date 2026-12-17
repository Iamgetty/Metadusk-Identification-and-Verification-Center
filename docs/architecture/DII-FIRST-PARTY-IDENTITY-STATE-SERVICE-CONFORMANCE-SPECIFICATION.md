# DII standalone first-party identity-state service — conformance specification

- **Status:** Proposed qualification contract; not approved for implementation or production
- **Date:** 2026-12-17
- **Scope:** Standalone + first-party DII identity-state service only
- **Parent:** ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md
- **Companion:** DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-REFERENCE-ARCHITECTURE.md
- **Logical schema:** DII-FIRST-PARTY-IDENTITY-STATE-LOGICAL-SCHEMA-SPECIFICATION.md
- **Engine:** Neutral; Aurora PostgreSQL is a qualification candidate, not selected
- **Excluded:** MIS + first-party, delegated identity, customer-owned DB, MAS credential/authentication state, MTS
- **Change class:** Documentation only

## 1. Purpose and qualification boundary

This document defines the evidence that a future implementation must produce before the standalone first-party identity-state service can be considered conformant. It turns the authority, reference architecture and logical schema into observable acceptance criteria.

It is not a test implementation, executable runner, API contract, SQL schema, migration, endpoint definition, infrastructure plan or authorization to provision or implement. No test result is claimed by this specification.

The service is qualified only when tests execute against the real candidate service and its selected durable database, with multiple service instances and independent tenant contexts. Unit tests, mocks, an in-memory adapter, a single-process preview, or a green build alone cannot establish durable-state conformance.

The qualification target is the state service's narrow responsibility: tenant-scoped durable identity state and transactions authorized by DII. DII remains the logical identity and policy authority. MAS remains the credential and authentication authority. MIS remains storage-only. MTS remains database-free and transient.

## 2. Normative test conventions

- Every test uses synthetic identities, tenants, organizations, provider references and keys. Never use live customer or production identity data.
- Every test records the tested service build, database engine/version/configuration, schema version, test-run ID, tenant fixture IDs, timestamps and result evidence.
- Use at least two independent tenants (A and B), two clients or workload bindings where supported, and at least two service instances for concurrency and isolation tests.
- Test data must be deterministic and reproducible. Random identifiers must be generated from a recorded test seed or captured in the run manifest.
- Negative tests must assert both the externally observable result and the absence of unauthorized side effects.
- A test passes only when its postconditions are read back from a fresh connection or service instance. Do not rely solely on the response returned by the command under test.
- All state-changing tests must be safe to repeat and must clean up only their own synthetic fixtures.
- Capture no secrets, raw credentials, private keys, raw proofing evidence or unnecessary PII in logs or artifacts.
- A skipped, mocked, quarantined or not-applicable test is not a pass. Any exception requires a documented rationale and explicit owner approval; security-critical cases cannot be waived by a test runner.
- The exact API operations and wire format are intentionally unspecified here. Tests must bind to a separately approved, versioned service contract.

## 3. Qualification profiles and test layers

| Layer | Target | What it proves | What it does not prove |
|---|---|---|---|
| Unit/property | Pure canonicalization, validation and policy-independent helpers | Deterministic local behavior | Database atomicity, tenant isolation or durability |
| Service contract | Real service API with synthetic callers | Authentication, authorization envelope, validation and error semantics | Database recovery unless backed by real persistence |
| Database integration | Real selected database and production-equivalent roles | Constraints, transactions, RLS/equivalent isolation and persistence | Fleet failover and operational recovery |
| Multi-instance | At least two service instances sharing the selected authority | Cross-instance concurrency, idempotency and revocation visibility | Regional disaster recovery |
| Resilience | Controlled process, connection and database faults | Fail-closed behavior and safe retry/reconciliation | Full production SLO unless measured at representative load |
| Recovery | Restored backup or isolated recovery environment | Data integrity, RPO/RTO evidence and service re-entry controls | Production approval |
| Security assessment | Independent threat-led review and targeted testing | Security design and implementation findings | Legal/privacy approval or owner launch approval |

## 4. Tenant identity, isolation and authorization

### Required cases

1. **Authenticated tenant derivation:** The service derives tenant and client context from authenticated DII workload identity and server-controlled binding. A caller-supplied tenant field cannot select or override the tenant.
2. **Unknown binding:** Unknown, disabled, expired or mismatched workload bindings are rejected before any state read or write.
3. **Cross-tenant read denial:** Tenant A cannot read Tenant B identities, identifier fingerprints, registration requests, audit events, organization relationships, proofing references or privacy requests, even when it knows valid opaque IDs.
4. **Cross-tenant mutation denial:** Tenant A cannot update, revoke, export, delete or otherwise mutate Tenant B state by changing an identifier, correlation reference or request body.
5. **Cross-tenant uniqueness isolation:** A uniqueness conflict in Tenant A does not reveal whether a matching identity exists in Tenant B.
6. **Client boundary:** A client binding cannot read or mutate another client’s state unless a separately approved tenant policy explicitly grants that operation.
7. **RLS defense in depth (PostgreSQL candidates):** Every tenant-owned relation has RLS enabled and forced. Tests run using the actual non-owner runtime role, not a superuser, table owner or migration role.
8. **Privilege separation:** The runtime role cannot disable RLS, change policies, alter schema, create roles, assume migration privileges or read unrestricted tenant data.
9. **Pool isolation:** Tenant context is transaction-scoped and does not leak when pooled connections are reused after commit, rollback, timeout or cancellation.
10. **Background work:** Scheduled, asynchronous and operator-triggered work is tenant-scoped, authenticated, least-privileged and auditable; there is no implicit global scan.
11. **Error non-disclosure:** Unauthorized and unknown-object responses do not reveal another tenant's existence, identifier, profile or state.
12. **Audit access:** Tenant audit reads are tenant-scoped; privileged cross-tenant support access requires a separately authorized, time-bounded and auditable control-plane path.

### Acceptance criteria

- No cross-tenant read or write succeeds in the full negative-test matrix.
- Every tenant-owned read and mutation has an explicit tenant predicate in addition to database enforcement.
- PostgreSQL RLS tests use the deployed runtime role and real policy configuration.
- Connection-pool reuse tests show no tenant-context contamination.
- All denials leave the target tenant's records and audit stream unchanged, except for any explicitly approved security telemetry that is itself tenant-safe.

## 5. Registration atomicity, idempotency and duplicate detection

### Required cases

1. **First registration:** A valid request creates exactly one identity, one durable registration result and the required audit event in a single atomic transaction.
2. **Exact retry:** Repeating the same tenant/client/request reference and canonical request content returns the same stable result without creating another identity or duplicate registration event.
3. **Changed-content conflict:** Reusing a request reference with different canonical content returns a conflict and does not disclose the original identity reference.
4. **Concurrent exact retry:** Many concurrent requests with the same request reference and content across multiple service instances produce one durable identity and one canonical result.
5. **Concurrent duplicate identifier:** Two different request references attempting to register the same identifier within the approved uniqueness scope result in one winner; the loser receives a non-enumerating conflict.
6. **Tenant separation:** The same identifier may be registered in separate tenants if and only if the approved uniqueness policy is tenant-scoped. No global uniqueness is inferred.
7. **Transaction rollback:** Faults between identity creation, idempotency reservation/result and audit append leave none of the partial records committed.
8. **Commit response loss:** If the transaction commits but the response is lost, retrying the same request reference recovers the committed result exactly.
9. **Pre-commit connection loss:** If the transaction did not commit, retrying the same request reference safely creates one result.
10. **Digest protection:** Stored request bindings and identifier indexes use the approved keyed construction; no plain unsalted hash of low-entropy PII is persisted.
11. **Canonicalization stability:** Equivalent input forms follow the approved canonicalization rules; invalid or ambiguous forms are rejected rather than normalized differently across service versions.
12. **Fingerprint rotation:** During a separately approved rotation procedure, old and new key versions cannot create duplicate identities or permit a lookup gap; rollback and completion are tested.
13. **Enumeration resistance:** Registration outcomes do not disclose whether an email, phone or other identifier belongs to an existing tenant identity.
14. **Abuse controls:** Rate limits and anomaly controls cannot be bypassed by spreading retries across service instances.

### Acceptance criteria

- Exactly one identity and one canonical registration result exist for each successful request reference.
- Identity, registration outcome and audit event are committed together or not at all.
- Every retry outcome is deterministic for the same request reference and canonical content.
- Changed-content reuse never returns the original subject reference.
- Concurrent duplicate creation is arbitrated by a durable uniqueness constraint or equivalent proven serialization primitive, not an application-only pre-check.
- The final identifier uniqueness scope and canonicalization rules must be owner-approved before this suite can pass.

## 6. Identity lifecycle, versioning and revocation

### Required cases

1. **Allowed transitions:** Each approved lifecycle transition succeeds only from an allowed source state.
2. **Forbidden transitions:** Illegal, backward or terminal-state transitions are rejected without state mutation.
3. **Optimistic concurrency:** Two updates using the same expected version cannot both succeed; one receives a version conflict and must reload.
4. **Atomic audit:** Every committed lifecycle transition writes exactly one corresponding audit event in the same transaction.
5. **Revocation visibility:** Revocation becomes visible to all service instances within the explicitly approved consistency objective.
6. **Idempotent revocation:** Repeating the same revocation command/reference returns the same final state without duplicate transition events.
7. **Reactivation:** Reactivation is denied unless an explicit DII policy and versioned contract permit it; the service does not infer permission.
8. **Recovery state:** Any durable recovery marker or request is tenant-scoped, versioned, auditable and cannot itself authenticate a user.
9. **Pending credential boundary:** The service does not invent pending-credential or activation states. Such states require a separately approved DII–MAS protocol revision.
10. **MAS independence:** No identity-state operation reads or writes password verifiers, passkeys, MFA factors, challenges, sessions, refresh tokens or signing keys.

### Acceptance criteria

- State versions are monotonically increasing per identity.
- Concurrent updates have a single winner for a given expected version.
- Every successful state change and revocation is durable and has an audit event.
- Authentication eligibility remains governed by MAS and the approved DII–MAS contract, not by an undocumented state-service shortcut.

## 7. Audit integrity, privacy and data minimization

### Required cases

1. **Append-only permissions:** The normal runtime role cannot update or delete committed audit events.
2. **Transactional completeness:** Registration and lifecycle events are committed atomically with the state change they describe.
3. **Ordering:** The selected per-tenant or per-identity ordering mechanism has no duplicate sequence numbers and behaves correctly under concurrent writers.
4. **Integrity verification:** If a hash chain, signature or checkpoint mechanism is selected, independent verification detects altered, missing, reordered or truncated events.
5. **Key lifecycle:** Audit integrity key rotation, access control, compromise response and verification of historical events are tested.
6. **Privacy minimization:** Events contain only approved event metadata and opaque references; they exclude passwords, tokens, MFA secrets, raw proofing documents, biometrics and unnecessary PII.
7. **Redaction/deletion:** Approved privacy workflows remove or irreversibly de-identify eligible identity data without silently rewriting immutable audit history.
8. **Legal hold:** A hold is explicit, scoped, approved, time-bounded or periodically reviewed, and release is recorded. No indefinite hidden retention exception is allowed.
9. **Access logging:** Privileged reads, exports, deletion actions and break-glass access produce attributable control-plane evidence.
10. **No second authority assumption:** Audit integrity design does not silently introduce another database, object store, queue or witness service.

### Acceptance criteria

- The audit integrity strategy, retention, redaction and deletion model are selected and independently reviewed before production.
- Tests prove detection of each corruption class claimed by the chosen integrity design.
- Privacy review confirms every persisted field and event attribute has an approved purpose and retention rule.

## 8. Privacy requests, retention and deletion

Required tests cover authenticated request ownership, tenant boundaries, export completeness, export redaction, deletion eligibility, grace/cancellation behavior if adopted, legal holds, downstream MAS coordination, retry safety, partial-failure reconciliation and evidence of completion.

A privacy workflow must not delete or mutate MAS credential/authentication state through an unauthorized database shortcut. Cross-service deletion and retention semantics require explicit versioned DII–MAS coordination. A successful API response alone is insufficient: completion must be verified from durable state and the approved downstream acknowledgements.

Acceptance criteria cannot be finalized until data classification, lawful basis, retention periods, export scope, deletion semantics and legal-hold policy receive privacy/legal and owner approval.

## 9. Failure handling, durability and availability

### Required fault injections

- Kill a service process before transaction start, during transaction execution and after commit but before response.
- Drop the client connection at each transaction boundary.
- Terminate a database connection and force pool replacement.
- Make the database unavailable, read-only, storage-constrained or unable to accept writes.
- Trigger transaction serialization/deadlock retries where supported.
- Restart all service instances while requests are in flight.
- Simulate DNS, TLS, certificate-expiry and service-authentication failures.
- Exercise database failover using the selected engine's supported mechanism.
- Restore from a backup into an isolated environment and replay only the approved recovery procedure.
- Simulate a region-level outage only after a topology has been selected and authorized.

### Required behavior

- Stateful operations fail closed when the selected authority is unavailable or its integrity cannot be established.
- No memory, MIS, customer DB, KV, object store or alternate provider fallback is permitted.
- Unknown commit outcomes are reconciled using stable request references; do not destructively compensate by deleting possibly committed identities.
- Read-only degraded behavior is allowed only if explicitly specified by the approved operation contract and does not imply that writes are available.
- Readiness reports the exact required state-service dependency health; liveness remains independent.
- Recovery must prevent stale or split-brain writers from accepting conflicting identity mutations.

### Acceptance criteria

The owner must approve numeric availability, RPO, RTO, failover and recovery objectives before qualification. The measured result must meet those targets under repeatable fault injection. No target is invented by this document.

## 10. DII–MAS cross-service registration and recovery

The current DII–MAS v0.1 contract does not establish the proposed pending/active enrollment saga. Therefore:

- No test may assume pending/active states, a completion operation or a new endpoint until a versioned contract is approved.
- The future contract must define durable MAS enrollment intent, stable cross-service correlation, credential persistence atomicity inside MAS, DII identity reservation/activation semantics, exact retry behavior, reconciliation, timeouts and terminal failure handling.
- Tests must cover process crash and response loss after every durable transition, concurrent duplicate requests, replay, changed-content request reuse, MAS credential commit failure, DII state-service outage and recovery after an ambiguous timeout.
- MAS must not authenticate an account until its own credential state and the DII identity state satisfy the approved activation contract.
- Neither service may directly access the other's database or assume a distributed transaction.

This section is a set of required future proof points, not approval of the saga or contract revision.

## 11. Backup, restore and disaster recovery evidence

Before a database product and topology are selected, qualification must define:

- backup frequency and retention;
- point-in-time recovery window;
- encryption and key custody for backups;
- restore authorization and separation of duties;
- regional recovery topology, if any;
- RPO/RTO and failover objectives;
- consistency checks across identity, registration, identifier-index and audit relations;
- post-restore reconciliation and service re-entry controls;
- periodic restore-test cadence and evidence retention.

A successful backup job is not proof of recoverability. The qualification run must restore into an isolated environment, verify referential integrity, verify audit integrity, execute tenant-isolation tests, and demonstrate that duplicate registration/retry semantics remain correct after recovery.

## 12. Security, observability and operational controls

Required evidence includes:

- authenticated and authorized DII workload identity; trust-root, key rotation, freshness and replay controls;
- TLS verification and service-to-service credential lifecycle;
- least-privilege database roles and separated migration/operator/runtime identities;
- secret redaction in application, database, proxy and CI logs;
- bounded request sizes, timeouts, connection pools and concurrency;
- structured metrics for availability, latency, conflicts, retries, transaction aborts, pool pressure, failover and recovery;
- no metric labels or traces containing raw identifiers or other PII;
- alerting for tenant-isolation denials, privileged access, integrity failures, anomalous registration conflicts and recovery events;
- documented incident response, key compromise, suspected cross-tenant access and privacy incident playbooks;
- immutable or independently controlled control-plane audit for privileged operator activity.

Observability must not become a secondary store of identity payloads.

## 13. Exit criteria and evidence package

The standalone first-party profile remains unqualified until all applicable criteria below are satisfied:

- [ ] The service ownership, operating model and selected engine/topology are explicitly approved.
- [ ] Data classification, tenant model, identifier uniqueness scope and privacy/legal rules are approved.
- [ ] A physical schema and migration strategy are reviewed against the logical schema specification.
- [ ] Tenant isolation passes across all tenant-owned relations and every service operation.
- [ ] Registration atomicity, exact retries, changed-content conflicts, duplicate detection and concurrency pass on the real database.
- [ ] Lifecycle, versioning, revocation and audit transaction tests pass.
- [ ] Audit integrity, retention, redaction and deletion model is selected and independently verified.
- [ ] DII–MAS protocol revision and credential persistence/recovery behavior are approved and pass cross-service fault tests.
- [ ] Backup restore, failover, RPO/RTO and disaster recovery pass measured qualification.
- [ ] Independent security review is complete and all critical/high findings are resolved or explicitly dispositioned by the proper authority.
- [ ] Operational runbooks, monitoring, alerting, incident response and support access controls are approved.
- [ ] The real standalone first-party conformance runner records reproducible evidence at the exact candidate build and configuration.
- [ ] The owner explicitly approves implementation/provisioning and, separately, production activation.

The evidence package must include the test manifest, exact source/build identifiers, engine/configuration, schema version, role grants and RLS policy inventory, test results, fault-injection timelines, restore evidence, unresolved findings, exceptions and signed approvals. Do not publish secrets, raw PII or credential material in the evidence.

## 14. Explicit exclusions and non-decisions

This specification does not:

- qualify or authorize MIS + first-party;
- change delegated identity or customer-owned DB authority;
- make DII Identity Core database-backed;
- authorize a database product, AWS account, region, cluster, network, API path, IAM role, secret or key service;
- authorize physical schema, migrations, code, endpoints, test-runner wiring or deployment;
- approve the proposed DII–MAS pending/active saga or alter DII–MAS v0.1;
- move credentials, MFA, sessions, tokens or signing keys from DII to the state service;
- change MTS's zero-database/transient boundary;
- qualify any of the six storage/authority profiles or authorize production use.

## 15. Decision log

- 2026-12-17: Added as a documentation-only qualification proposal after the engine-neutral logical schema specification.
- 2026-12-17: Confirmed scope is standalone + first-party only; MIS + first-party remains unresolved.
- 2026-12-17: Aurora PostgreSQL remains a candidate for detailed qualification, not a selected engine.
- 2026-12-17: No implementation, provisioning, migration, endpoint or production approval is implied.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. The selected implementation uses private Aurora subnets and a private IAM-authenticated API Gateway endpoint; the state Lambda accesses Aurora through RDS Data API. DII Identity Core remains database-free and has no database credentials or direct database connection. The detailed selected topology and security baseline are in [ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This selection does not finalize the DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment intent persistence, privacy/retention, or operational recovery contracts. It does not qualify production use, authorize live provisioning or deployment, extend the service to MIS + first-party, or change MAS/MIS/MTS ownership. The new service implementation is under review in feature branch `feat/dii-aurora-identity-state-authority`; all runtime and infrastructure changes remain subject to exact-head CI, independent security/privacy review and deployment gates.
