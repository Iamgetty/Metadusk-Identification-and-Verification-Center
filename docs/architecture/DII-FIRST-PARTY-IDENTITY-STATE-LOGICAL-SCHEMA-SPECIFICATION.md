# DII standalone first-party identity-state service — logical schema specification

- **Status:** Review proposal; not an approved physical schema or migration
- **Date:** 2026-12-17
- **Scope:** Standalone + first-party DII only
- **Parent:** ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md
- **Companion:** DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-REFERENCE-ARCHITECTURE.md
- **Engine:** Intentionally neutral; Aurora PostgreSQL is the first candidate for qualification, RDS PostgreSQL the relational alternative
- **Excluded:** MIS + first-party, delegated identity, customer-owned DB, MAS credentials/authentication state, MTS
- **Change class:** Documentation only

## 1. Purpose and design boundary

This specification turns the reference architecture's logical entities into a reviewable field, key, constraint, index and transaction contract. It is deliberately independent of SQL dialect, AWS product, ORM, migration tool and deployment topology.

It is not a physical schema, DDL, migration, endpoint contract, API payload, data-retention approval or authorization to implement. Types below are logical types. A physical design must map them to the selected engine and prove the stated semantics with integration tests.

The proposed service boundary remains:

- DII Identity Core is database-free and owns identity policy and decisions.
- A separately operated Metadusk identity-state service owns durable transactions for standalone + first-party only.
- Only that state service connects to its selected database. DII has no database URL, driver, role or credentials for it.
- MAS owns credentials, passkeys, MFA, authentication challenges, sessions, refresh tokens and token/JWKS operations.
- MIS remains storage-only. MIS + first-party is unresolved and excluded.
- MTS remains database-free and transient.

No database product, region, account, topology, API route, IAM role, secret, encryption service, key algorithm, retention period or RPO/RTO is selected here.

## 2. Global conventions

### 2.1 Identifiers and time

- `tenant_id`, `identity_id`, `registration_id`, `event_id`, `relationship_id`, `decision_ref_id` and `privacy_request_id` are opaque, non-semantic identifiers.
- IDs must not encode email, phone, government identifiers, tenant names or other personal data.
- Use a consistent globally unique identifier representation supported by the selected engine. UUID is a candidate logical representation, not a requirement to expose UUIDs externally.
- All persisted timestamps are UTC instants with an agreed precision. Do not use local wall-clock time as an ordering guarantee.
- Identity lifecycle ordering uses an explicit monotonically increasing version/sequence, not timestamps alone.
- Every tenant-owned record includes a non-null `tenant_id`; tenant ownership is part of every tenant-owned primary/unique key and foreign-key relationship.

### 2.2 Nullability and canonical values

- Required fields are non-null unless explicitly marked optional below.
- Optional fields distinguish absent from present-but-empty. The canonical request format must preserve that distinction.
- Enumerations are versioned contracts. Unknown values fail closed; never silently coerce a new status to an existing one.
- User-supplied free-form attributes are not accepted as arbitrary database columns or unrestricted JSON.
- All attribute allow-lists, normalization rules and classifications require privacy and product approval before physical design.

### 2.3 Tenant context

The service derives tenant and client context from the authenticated DII workload identity and a server-controlled binding. A request-body `tenant_id` is never authoritative. The resolved tenant context is attached to the transaction and used for every query, mutation, foreign key and RLS policy.

## 3. Logical relations and attribute dictionary

### 3.1 tenant_registry

Purpose: controlled namespace and lifecycle for tenants known to the Metadusk identity-state service. It is not a public tenant self-registration API.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Primary key |
| lifecycle_state | Versioned enum | No | Only owner-approved states; suspended tenants reject stateful commands |
| created_at | UTC instant | No | Immutable creation time |
| updated_at | UTC instant | No | Updated on controlled lifecycle change |
| state_version | Positive integer | No | Monotonic compare-and-set version |
| suspended_at | UTC instant | Yes | Required only for a suspended state, subject to approved state model |

Constraints:
- Primary key: `tenant_id`.
- State transitions are privileged control-plane operations and are audited.
- No tenant can create or reassign its own `tenant_id`.
- Tenant deletion is not an ordinary cascade; retention, legal holds and subject export/deletion must be reconciled first.

### 3.2 tenant_client_binding

Purpose: server-managed mapping from an authenticated DII service principal/client to an authorized tenant and operation set. This is a trust/configuration record, not a user-editable identity attribute.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | FK to tenant_registry |
| client_id | Opaque client reference | No | Stable DII client binding |
| service_principal_ref | Opaque service identity reference | No | Must match authenticated workload identity |
| binding_state | Versioned enum | No | Active, suspended or retired semantics to be finalized |
| operation_set_version | Version string/ref | No | Identifies approved operation policy |
| valid_from | UTC instant | No | Binding effective time |
| valid_until | UTC instant | Yes | Optional expiry |
| binding_version | Positive integer | No | Monotonic change version |

Constraints and indexes:
- Candidate primary key: `(tenant_id, client_id)`.
- A service principal may map to multiple tenants only if explicit policy allows it; otherwise enforce uniqueness on the authenticated principal.
- Index the authenticated `service_principal_ref` for lookup.
- Changes require controlled audit and must not permit a caller to select another tenant by supplying an arbitrary client ID.

Open decision: whether this binding is stored in the same database or supplied by a separately controlled configuration authority. If stored here, it must be provisioned through a distinct privileged control-plane path, not the DII data API. This specification does not decide that placement.

### 3.3 identity

Purpose: canonical first-party identity state owned by DII policy, excluding authentication credentials and factors.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant component of all keys |
| identity_id | Opaque ID | No | Internal identity identifier |
| subject_ref | Opaque external-safe reference | No | Unique within tenant; never derived from PII |
| lifecycle_state | Versioned enum | No | Exact state machine remains subject to DII lifecycle approval |
| identity_version | Positive integer | No | Incremented on every committed lifecycle/profile mutation |
| profile_schema_version | Version string/integer | No | Defines approved profile attribute schema |
| profile_attributes | Approved structured value | Yes | Only explicitly classified/allowed identity attributes; encryption/normalization policy pending |
| created_at | UTC instant | No | Immutable |
| updated_at | UTC instant | No | Changes with identity version |
| activated_at | UTC instant | Yes | Only when approved lifecycle includes activation |
| revoked_at | UTC instant | Yes | Only when revoked |
| deletion_requested_at | UTC instant | Yes | Privacy workflow reference; not proof of deletion |
| deleted_at | UTC instant | Yes | Only after approved deletion semantics are satisfied |

Constraints:
- Primary key: `(tenant_id, identity_id)`.
- Unique key: `(tenant_id, subject_ref)`.
- Lifecycle state and timestamps must be mutually consistent under the approved state machine.
- No password hash, passkey, MFA secret, recovery code, authentication challenge, session, refresh token, OAuth credential or signing private key may be stored here.
- Do not make email globally unique. Human-identifier uniqueness is handled through the separate identifier index under an explicitly approved scope.
- No cross-tenant uniqueness is inferred.

Open decision: exact profile attribute set, whether profile attributes are stored as typed columns or a versioned structured value, field-level encryption, and which attributes are required for first-party identity. No arbitrary extensible PII blob is approved.

### 3.4 registration_request

Purpose: durable idempotency reservation and final result for first-party registration.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant scope |
| client_id | Opaque client reference | No | Bound to authenticated service principal |
| registration_request_ref | Opaque stable request reference | No | Caller-generated once and reused on every retry |
| registration_id | Opaque ID | No | Internal durable registration record ID |
| canonicalization_version | Version string/integer | No | Exact deterministic canonicalization contract |
| request_digest | Keyed digest bytes | No | Digest of canonical request; never plain unsalted PII hash |
| digest_key_ref | Opaque key/version reference | No | Allows verification/rotation policy without storing key material |
| processing_state | Versioned enum | No | Internal state; terminal semantics must be defined |
| outcome_code | Versioned enum | Yes | Set on terminal result |
| identity_id | Opaque ID | Yes | FK to identity within same tenant; absent when no identity was created |
| result_schema_version | Version string/integer | Yes | Version of stable retry result |
| created_at | UTC instant | No | Reservation time |
| completed_at | UTC instant | Yes | Set once on terminal completion |

Constraints and indexes:
- Primary key: `(tenant_id, registration_id)`.
- Unique idempotency key: `(tenant_id, client_id, registration_request_ref)`.
- FK: `(tenant_id, identity_id)` references `identity(tenant_id, identity_id)`.
- Index on `(tenant_id, identity_id)` for authorized history/reconciliation.
- Terminal state requires a terminal outcome and `completed_at`; non-terminal state must not expose a completed result.
- The request digest and its key reference are immutable after reservation. A changed payload cannot overwrite the original digest.

Retry rules:
- Same tenant/client/reference + same canonical digest returns the same stable result.
- Same tenant/client/reference + different digest returns conflict without disclosing the original identity reference or payload.
- Same request reference under a different tenant/client is a distinct namespace and must not reveal the other reservation.
- A request reference is not a bearer credential; it is usable only with authenticated, authorized service context.

Open decision: whether a registration row may be externally observable while in progress, or whether reservation and completion are committed in one transaction with no durable intermediate state. The default candidate is a single atomic transaction; no cross-request long-running pending reservation is assumed.

### 3.5 identity_identifier_index

Purpose: tenant-scoped duplicate detection for a narrowly approved set of identifier types.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant scope |
| identifier_type | Versioned enum | No | Only owner-approved identifier classes |
| identifier_fingerprint | Fixed-length keyed digest | No | HMAC-like keyed fingerprint; algorithm/key choice pending |
| fingerprint_key_ref | Opaque key/version reference | No | Supports controlled rotation |
| identity_id | Opaque ID | No | FK to identity within same tenant |
| created_at | UTC instant | No | Immutable |

Constraints and indexes:
- Candidate primary/unique key: `(tenant_id, identifier_type, identifier_fingerprint)` if the approved policy permits one identity per identifier per tenant.
- FK: `(tenant_id, identity_id)` references identity.
- Index: `(tenant_id, identity_id)`.
- A fingerprint collision must fail safely and be handled as a potential collision, not automatically merge identities.
- Do not store a plain unsalted hash of email, phone, government ID or other low-entropy identifier.
- Clear normalized identifiers are not retained in this relation by default.

Open decisions:
- Which identifier types are necessary and lawful.
- Normalization rules per type.
- Uniqueness scope (tenant, organization, or other explicitly approved domain).
- Fingerprint algorithm, key custody, rotation, dual-read migration and collision resolution.
- Whether multiple active identifiers of the same type may be attached to one identity.

### 3.6 identity_audit_event

Purpose: privacy-minimized, append-only record of identity registration and lifecycle actions.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant scope |
| event_id | Opaque ID | No | Stable event identifier |
| tenant_event_sequence | Positive integer | No | Strictly increasing within the selected chain scope, if adopted |
| identity_id | Opaque ID | Yes | FK when event is identity-specific |
| registration_id | Opaque ID | Yes | FK when event relates to registration |
| actor_ref | Opaque principal/service reference | No | No bearer token or credential |
| event_type | Versioned enum | No | Controlled catalogue |
| outcome | Versioned enum | No | Controlled result |
| identity_version | Positive integer | Yes | Version resulting from the event |
| correlation_ref | Opaque reference | Yes | Non-secret trace correlation |
| event_time | UTC instant | No | Event time; sequence defines order |
| event_schema_version | Version string/integer | No | Canonical event format |
| minimal_event_data | Approved structured value | No | Strict allow-list; no raw request or PII |
| previous_event_digest | Digest bytes | Yes | Only if hash-linked chain is approved |
| event_digest | Digest bytes | Yes | Only if tamper-evidence scheme is approved |
| signing_key_ref | Opaque key reference | Yes | Reference only; no key material |

Constraints and indexes:
- Primary key: `(tenant_id, event_id)`.
- Unique sequence: `(tenant_id, tenant_event_sequence)` if tenant-wide ordering is selected.
- FKs to identity and registration are composite tenant-aware keys.
- Index: `(tenant_id, identity_id, event_time)`.
- Runtime role may append and perform authorized tenant-scoped reads; it may not update/delete committed events.
- Corrections are new events.
- Event append must occur in the same transaction as the identity or registration mutation it records.

Open decisions: chain scope (tenant or identity), event sequence allocation, canonical encoding, digest/signature algorithm, checkpointing, signing-key custody, independent verification cadence, retention and lawful deletion/redaction. A second witness/database is not presumed. Do not claim immutability against a database administrator solely because runtime SQL privileges are append-only.

### 3.7 organization_relationship

Purpose: identity-to-organization relationship state where DII owns the relationship.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant scope |
| relationship_id | Opaque ID | No | Internal relation identifier |
| organization_ref | Opaque organization reference | No | Organization record authority must be confirmed |
| identity_id | Opaque ID | No | FK to identity in same tenant |
| relationship_type | Versioned enum | No | Controlled membership/relationship type |
| relationship_state | Versioned enum | No | Active, suspended, ended semantics to be approved |
| role_ref | Opaque role/catalogue reference | Yes | Reference only; DII policy remains authority |
| created_at | UTC instant | No | Immutable |
| updated_at | UTC instant | No | Updated on state transition |
| ended_at | UTC instant | Yes | Required only for terminal relationship state |
| relationship_version | Positive integer | No | Compare-and-set version |

Constraints and indexes:
- Primary key: `(tenant_id, relationship_id)`.
- FK: `(tenant_id, identity_id)` references identity.
- Indexes on `(tenant_id, organization_ref, relationship_state)` and `(tenant_id, identity_id, relationship_state)`.
- If duplicate active relationships are prohibited, enforce that with a selected-engine-compatible conditional uniqueness constraint after exact relationship semantics are approved.
- Do not assume the state service owns full organization profile, billing, documents or organization verification evidence.

Open decision: whether organization records themselves are in this service or remain in another approved DII metadata authority. This relation stores references only until that authority is decided.

### 3.8 proofing_decision_reference

Purpose: reference a completed identity proofing/verification decision without storing raw evidence.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant scope |
| decision_ref_id | Opaque ID | No | Internal reference |
| identity_id | Opaque ID | No | FK to identity |
| decision_ref | Opaque provider/verification decision reference | No | Opaque, non-secret |
| provider_ref | Opaque provider identifier | No | Approved provider catalogue |
| decision_outcome | Versioned enum | No | Approved outcome catalogue |
| assurance_level_ref | Opaque policy/assurance reference | Yes | Policy-defined reference |
| policy_version | Version string/ref | No | Identifies DII policy applied |
| decided_at | UTC instant | No | Decision time |
| expires_at | UTC instant | Yes | If decision has bounded validity |
| supersedes_decision_ref_id | Opaque ID | Yes | Same-tenant FK for replacement |
| created_at | UTC instant | No | Record creation time |

Constraints and indexes:
- Primary key: `(tenant_id, decision_ref_id)`.
- FK: `(tenant_id, identity_id)` references identity.
- Unique provider decision reference scope must be defined before enforcement.
- Index: `(tenant_id, identity_id, decided_at)`.
- Store no raw ID image, biometric, document, face template, provider payload or screening result.
- DII owns interpretation/policy; the state service stores the approved decision reference and outcome.

### 3.9 privacy_request

Purpose: durable identity export/deletion workflow metadata, not a bypass around retention or audit policy.

| Attribute | Logical type | Null? | Rule |
|---|---|---:|---|
| tenant_id | Opaque ID | No | Tenant scope |
| privacy_request_id | Opaque ID | No | Internal request ID |
| identity_id | Opaque ID | No | FK to identity |
| request_type | Versioned enum | No | Export, deletion or other approved privacy operation |
| request_state | Versioned enum | No | Explicit workflow state machine |
| requested_by_ref | Opaque actor reference | No | No session/token |
| requested_at | UTC instant | No | Request time |
| completed_at | UTC instant | Yes | Completion time |
| completion_ref | Opaque reference | Yes | Evidence pointer or completion receipt, not raw data |
| retention_exception_ref | Opaque approval reference | Yes | Only where a lawful, reviewed exception exists |

Constraints and indexes:
- Primary key: `(tenant_id, privacy_request_id)`.
- FK: `(tenant_id, identity_id)` references identity.
- Index: `(tenant_id, identity_id, requested_at)`.
- Deletion is not implemented as an uncontrolled cascade. The workflow must account for identifiers, relationships, proofing references, audit records, backups and MAS references under an approved retention/deletion policy.
- A tombstone may be needed to prevent accidental recreation, but its data and retention are unresolved and must be approved.

## 4. Required key, foreign-key and index inventory

At minimum, a relational physical design must implement and test these invariants:

| Relation | Primary/unique constraints | Required access indexes |
|---|---|---|
| tenant_registry | PK tenant_id | State/lifecycle lookup if operationally needed |
| tenant_client_binding | PK (tenant_id, client_id); controlled uniqueness for service principal mapping | service_principal_ref |
| identity | PK (tenant_id, identity_id); unique (tenant_id, subject_ref) | (tenant_id, lifecycle_state, updated_at) only if supported query needs it |
| registration_request | PK (tenant_id, registration_id); unique (tenant_id, client_id, registration_request_ref) | (tenant_id, identity_id) |
| identity_identifier_index | Unique (tenant_id, identifier_type, identifier_fingerprint), subject to matching policy | (tenant_id, identity_id) |
| identity_audit_event | PK (tenant_id, event_id); optional unique (tenant_id, tenant_event_sequence) | (tenant_id, identity_id, event_time) |
| organization_relationship | PK (tenant_id, relationship_id) | (tenant_id, organization_ref, relationship_state); (tenant_id, identity_id, relationship_state) |
| proofing_decision_reference | PK (tenant_id, decision_ref_id) | (tenant_id, identity_id, decided_at) |
| privacy_request | PK (tenant_id, privacy_request_id) | (tenant_id, identity_id, requested_at) |

All foreign keys between tenant-owned records include tenant_id. A child row cannot refer to a parent in another tenant even if an identifier is guessed or leaked.

Do not add speculative indexes. Every physical index must map to a documented query, uniqueness invariant or operational requirement and be validated against representative query plans and write amplification.

## 5. Tenant isolation and database privilege contract

The selected relational engine must prove all of the following:

1. Every tenant-owned table has non-null tenant_id and enforced tenant-aware keys.
2. RLS is enabled and forced on every tenant-owned relation where the engine supports PostgreSQL RLS.
3. Runtime DB role is not superuser, table owner or BYPASSRLS and has no DDL, role-management or migration rights.
4. Migration/owner role is separate, time-bounded and unavailable to the DII service.
5. Tenant context is set transaction-locally only after authenticating the DII workload and resolving its server-side tenant/client binding.
6. Every repository query includes explicit tenant predicates in addition to RLS.
7. Connection pool reuse cannot leak transaction-local tenant context; rollback, cancellation and timeout paths are tested.
8. Background jobs, privacy workflows and operator tooling use explicit tenant-scoped authorization and audited access.
9. Cross-tenant read, write, foreign-key, uniqueness, export and inference tests fail closed against the actual engine and runtime role.
10. A control-plane/DB administrator threat model is documented; RLS is not represented as protection from a malicious superuser.

For a non-PostgreSQL challenger, the same semantic requirements apply. It must demonstrate equivalent tenant isolation, constraints, atomicity and operational evidence; weaker controls cannot be waived merely because the engine lacks PostgreSQL features.

## 6. Atomic registration transaction contract

The default candidate is one short transaction that commits the registration reservation, identity result, identifier uniqueness claim and audit event together.

Engine-neutral command outline:

1. Authenticate DII workload and resolve tenant/client binding outside the database request body.
2. Validate the registration schema and canonicalization version.
3. Compute a keyed canonical request digest using an approved key reference; do not persist raw canonical PII as an idempotency shortcut.
4. Begin a transaction and establish transaction-local tenant context.
5. Attempt to reserve the unique `(tenant_id, client_id, registration_request_ref)`.
6. If reservation already exists, compare digest/key version under the approved rotation policy:
   - same canonical content: return the committed result;
   - changed content: conflict, with no prior identity reference disclosure.
7. Enforce the approved tenant-scoped identifier uniqueness rule using a database constraint as the concurrency arbiter.
8. Create the identity and approved identifier fingerprint references.
9. Write the terminal registration result and append the corresponding audit event.
10. Commit; only then return success.

The exact lock/isolation/conditional-write algorithm is engine-specific and must be validated with concurrency tests. An application-level “check then insert” without a unique constraint is prohibited.

### Required transaction outcomes

- First valid request creates at most one identity and one registration result.
- Equivalent concurrent retries converge on the same stable result.
- Changed-content reuse conflicts and reveals no prior identity reference.
- Concurrent duplicate identifiers cannot bypass the approved uniqueness rule.
- Crash before commit leaves no partial identity, reservation, identifier claim or audit event.
- Crash after commit but before response is recovered by retrying the same request reference.
- Unknown commit outcome is not treated as rollback; retry uses the same reference.
- Authority outage fails closed. No in-memory, MIS, customer DB, KV, object store or alternate-provider fallback.

## 7. Lifecycle and audit transaction contract

Every lifecycle/profile mutation:
- supplies the expected identity_version;
- verifies tenant and authorized identity reference;
- applies only a DII-approved state transition;
- increments identity_version exactly once on success;
- appends one corresponding audit event in the same transaction;
- returns a conflict for stale versions;
- does not update/delete a previously committed audit event.

The exact lifecycle enum, permitted transitions, event catalogue and revocation consistency objective require DII policy approval. The schema must not silently add pending-credential states from the proposed MAS saga; those require a separately approved DII–MAS contract revision.

## 8. Canonicalization, keyed digest and fingerprint rotation

Before physical schema or implementation, define canonicalization per registration schema version:
- field allow-list and field ordering;
- Unicode normalization;
- whitespace and case rules per field;
- absent versus null versus empty;
- array ordering and duplicate handling;
- numeric and timestamp representation;
- normalization of each identifier type;
- canonicalization version migration and backward verification period.

The request digest and identifier fingerprint are separate cryptographic purposes and must use separate key references. Key material never resides in this database or DII process logs. Define key custody, rotation, revocation, backup/recovery and compromised-key response before implementation.

Rotation must not create a uniqueness gap. A candidate dual-fingerprint migration requires a period in which writes enforce uniqueness across both old and new fingerprint versions, with deterministic conflict handling. The exact algorithm is engine-specific and remains unapproved.

## 9. Privacy, retention and deletion decisions still open

No retention or legal basis is inferred here. Before implementation, privacy review must classify every field and decide:
- lawful purpose and minimum necessity;
- controller/processor and data-subject request responsibilities;
- residency and cross-border transfer constraints;
- retention by entity/event type;
- export format and authentication/authorization;
- deletion, pseudonymization and tombstone semantics;
- audit-event redaction/retention versus accountability requirements;
- backup/PITR deletion propagation and expiry;
- legal hold approval, scope, review date and release;
- downstream MAS reference reconciliation;
- whether any profile attribute requires field-level encryption or must not be retained.

Do not claim hard deletion from immutable backups before the actual backup lifecycle proves it.

## 10. Physical schema qualification checklist

A physical DDL proposal for a selected engine must not be authored until these decisions are closed:

- [ ] Final owner selection of service operating model and database engine.
- [ ] Tenant and client-binding authority, provisioning and suspension lifecycle.
- [ ] Exact identity profile attributes and classification.
- [ ] Identity lifecycle enum and permitted transition graph.
- [ ] Human identifier types, normalization, uniqueness scope and fingerprint key lifecycle.
- [ ] Canonical registration payload and digest algorithm/key custody.
- [ ] Whether registration is a single atomic transaction or has a separately justified reservation state.
- [ ] Audit sequence/chain/integrity and retention model.
- [ ] Organization record authority and relationship semantics.
- [ ] Proofing decision reference contract and provider identifier policy.
- [ ] Privacy export/deletion workflow and legal retention policy.
- [ ] PostgreSQL RLS, runtime/migration roles, connection pooling and tenant-context tests (or proven equivalent for another engine).
- [ ] Transaction isolation, retry, failover and unknown-outcome semantics proven under concurrency/fault injection.
- [ ] Backup, PITR, restore, DR, RPO/RTO, residency and availability targets.
- [ ] DII–MAS v0.2 enrollment protocol and MAS durable credential repository separately approved; no v0.1 invention.
- [ ] Independent security/privacy review and explicit owner implementation approval.

## 11. Explicit non-decisions

This specification does not:
- select Aurora PostgreSQL, RDS PostgreSQL, DynamoDB or any AWS service;
- select an account, region, VPC, subnet, topology, instance class or capacity;
- define SQL, DDL, migrations, ORM models or runtime repositories;
- define HTTP paths, request/response JSON, service DNS or deployment;
- define IAM, KMS/HSM, secret names/values, key algorithms or trust roots;
- authorize any production or staging resource mutation;
- extend the service to MIS + first-party;
- alter MAS, MIS, MTS, TradeMate or the existing DII runtime.

## 12. Decision log

- **2026-12-17:** Created engine-neutral logical schema specification as a companion to the reference architecture.
- **Pending:** Owner and independent reviewers to resolve listed data, lifecycle, privacy, engine and operational decisions before a physical schema is proposed.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. The selected implementation uses private Aurora subnets and a private IAM-authenticated API Gateway endpoint; the state Lambda accesses Aurora through RDS Data API. DII Identity Core remains database-free and has no database credentials or direct database connection. The detailed selected topology and security baseline are in [ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This selection does not finalize the DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment intent persistence, privacy/retention, or operational recovery contracts. It does not qualify production use, authorize live provisioning or deployment, extend the service to MIS + first-party, or change MAS/MIS/MTS ownership. The new service implementation is under review in feature branch `feat/dii-aurora-identity-state-authority`; all runtime and infrastructure changes remain subject to exact-head CI, independent security/privacy review and deployment gates.
