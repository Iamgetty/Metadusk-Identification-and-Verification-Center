# ADR: Metadusk-operated durable identity authority for standalone first-party DII

- **Status:** Scoped owner decision retained; product/region selection superseded by ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md
- **Date:** 2026-12-17
- **Decision owner:** Project owner
- **Scope:** DII standalone first-party storage/identity-authority profile only
- **Supersedes:** The no-fourth-mandatory-authority constraint from DII PR #272, but only for the standalone first-party profile and only to the extent stated below
- **Does not revive:** The superseded Cloudflare Durable Object/SQLite + AWS DynamoDB/S3 witness proposal

## Context

DII must support a standalone first-party profile without requiring a customer-owned database, while preserving the same externally observable identity capabilities required by the storage-mode parity contract. Those capabilities include registration, lifecycle, status/revocation, recovery, protocol state and privacy-minimised audit/history.

The DII–MAS v0.1 registration contract also requires tenant-scoped atomic reservation of `registrationRequestRef`, exact retry recovery, changed-content conflict detection, duplicate identity detection and durable identity references across concurrent requests, process restarts and service instances.

A stateless signing/verifying layer and user-held credentials cannot independently provide a globally consistent tenant registry, atomic concurrent create-or-read semantics, durable revocation or durable audit history. The previous no-fourth-authority constraint therefore made the standalone first-party requirements mutually unsatisfiable.

## Decision

The project owner approves in principle a **Metadusk-operated durable identity authority** for the standalone first-party DII profile. DII remains the system of record and policy authority for identity state.

This direction explicitly amends the no-fourth-mandatory-authority rule from merged PR #272 for this profile only. It does not authorize a particular cloud service, database, deployment topology or implementation. A detailed architecture ADR revision/decision record and independent security review are required before implementation or production use.

## Ownership boundaries

- **DII:** identity records and references, identity lifecycle/status/revocation, proofing and verification decisions/evidence references, organization relationships, authorization policy, registration idempotency and identity audit history.
- **MAS:** password verifiers, passkeys, MFA factors, app/service secrets, credential lifecycle, authentication challenges, risk/assurance, authentication sessions, refresh tokens, token issuance/signing/validation/revocation and JWKS.
- **MIS:** approved non-secret identity metadata and protocol state only. MIS is not an identity authority, credential vault, authentication authority, MFA system or trust service.
- **Customer-owned DB:** remains an optional customer-controlled integration; DII does not provision, own or operate it.
- **Delegated identity provider:** remains authoritative for customer-managed identity/account/password/session data under its versioned contract.

No profile may silently switch identity authority or fall back to another store when its selected authority is unavailable.

## Constraints preserved

- The durable authority applies only to standalone first-party DII; it does not make a Metadusk database mandatory for customer-database or delegated-provider modes.
- The MIS + first-party profile remains unresolved: MIS is not an identity authority, and the 2026-12-17 owner approval does not automatically extend this new service to the MIS storage mode. Keep that six-profile cell unqualified until a separate authority decision is recorded.
- TradeMate is not a DII launch dependency.
- MTS remains outside DII identity persistence and must not retain customer identities, credentials, sessions, verification evidence or provider payloads.
- No Render checks, AppDeploy, production deployment or infrastructure mutation is authorized by this ADR.
- The historical DO/SQLite Worker and portable two-authority prototype remain disconnected and are not approved implementation defaults.
- No hidden KV, object storage, process-local persistence or unreviewed fourth/fifth state service may be introduced.

## Candidate evaluation — not yet selected

The next design review must compare viable single-authority and tightly bounded alternatives (for example, relational transactional storage versus a key-value model with proven conditional-write/transaction semantics) against:

1. Atomic tenant-scoped registration reservation, exact retry, changed-content conflict, duplicate detection and cross-instance consistency.
2. Transactional identity + registration + audit boundaries, crash recovery and event delivery.
3. Lifecycle, revocation, recovery, export/deletion and tamper-evident audit requirements.
4. Tenant isolation, encryption, key custody/rotation, least privilege and separation of duties.
5. Backups, restore drills, disaster recovery, RPO/RTO, availability and operational ownership.
6. Data residency, retention/deletion, incident response and observability without sensitive payload leakage.
7. Latency, scale, cost and operating burden for initial and global workloads.
8. Conformance evidence for all six storage-mode/identity-authority profiles.

The design should prefer one clearly designated durable identity authority with adequate transactional guarantees over splitting state across multiple authorities without a demonstrated threat-model need. Audit signing and key custody are separate controls to evaluate; a second database/witness is not presumed necessary.

## Consequences

**Positive**
- Makes standalone first-party identity registration and lifecycle technically achievable without requiring customer infrastructure.
- Provides a coherent authority for atomic idempotency, durable identity state and recovery.
- Preserves MAS as the separate authentication authority and MIS as storage-only.

**Costs and risks**
- Metadusk assumes durable data stewardship, availability, security, privacy, backup, recovery and operational responsibilities.
- Additional infrastructure cost and independent security review are required.
- Data residency, deletion, incident response and disaster recovery become launch-critical design concerns.

## Explicitly not authorized

This ADR does not select RDS/Aurora PostgreSQL, DynamoDB, Cloudflare Durable Objects, SQLite, S3, R2, KV, a region, network topology, schema, API path, encryption/key-management service, IAM policy, secret, migration or deployment. It does not authorize production activation or change existing runtime code.

## Exit criteria before implementation

- Candidate assessment and threat model reviewed.
- Selected authority and ownership model approved in a final ADR revision.
- Atomic registration and lifecycle transaction design documented.
- Tenant isolation, privacy, retention/deletion, backup/restore and disaster-recovery designs reviewed.
- Independent security review completed with findings addressed.
- Profile-specific conformance runner and failure/recovery tests defined.
- Separate explicit approval obtained for infrastructure and implementation changes.

## Preliminary candidate screen — 2026-12-17 (not a final selection)

The current identity domain is relational: tenants, principals, subjects, organization relationships, lifecycle records, registration references and audit events have integrity constraints and transactional boundaries. The existing DII repository also already carries PostgreSQL migrations and PostgreSQL integration-test coverage. This is evidence for starting the evaluation with relational storage, not proof that any AWS product has been selected.

### Candidate 1: Amazon Aurora PostgreSQL

**Current leading candidate for detailed evaluation, not approved.** Its full PostgreSQL feature surface aligns with the existing DII SQL/migration model and provides relational constraints, transactions, joins and PostgreSQL extensions. It should be evaluated for the required tenant-scoped uniqueness, atomic create-or-read, multi-row transaction boundaries, RLS/tenant isolation, failover, backup/restore, operational complexity and cost. Aurora's managed storage/compute model and serverless capacity may be useful, but do not assume serverless means zero operational responsibility or zero cost.

### Candidate 2: Amazon RDS for PostgreSQL

**Credible alternative.** It preserves community PostgreSQL compatibility and portability, and may be a simpler cost-conscious fit at modest scale. Compare Multi-AZ availability/failover, instance sizing, connection management, backup/restore and operational overhead against Aurora. This may be preferable if portability and predictable initial cost outweigh Aurora-specific scaling and availability benefits.

### Candidate 3: Amazon DynamoDB

**Alternative requiring a stronger justification.** DynamoDB supports conditional writes and transactions, and can scale key-based access patterns without instance management. However, DII's relational identity model, joins, flexible operational queries, evolving schema and existing PostgreSQL implementation create additional data-modelling and query complexity. It should remain in the evaluation only if measured scale/availability requirements justify redesigning access patterns and proving every required atomic workflow with transactional semantics. Do not select it merely for hypothetical future scale.

### Preliminary disposition

Continue with Aurora PostgreSQL as the first candidate to validate, RDS for PostgreSQL as the direct relational alternative, and DynamoDB as a deliberate non-relational challenger. No service is selected. The final decision requires a workload model, failure/consistency analysis, regional and residency requirements, backup/restore design, security threat model, cost envelope and explicit owner approval.

Official starting references:
- Aurora PostgreSQL: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.AuroraPostgreSQL.html
- RDS for PostgreSQL: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_PostgreSQL.html
- DynamoDB: https://docs.aws.amazon.com/amazondynamodb/

## 2026-12-17 architecture refinement — preserve DII's database-free runtime boundary

The owner-approved direction is a **separately operated Metadusk durable identity-state service**, not a database embedded in or directly owned/managed by the DII application runtime.

- DII remains the logical identity authority: it owns identity policy, lifecycle decisions, proofing/verification decisions and the API contract.
- The separate service is the durable transactional state authority for the standalone first-party profile. It is not another customer-facing IdP and must not independently make identity-policy decisions.
- The DII application remains database-free and calls the service through a narrow, versioned, authenticated service API. It must not receive database credentials or open a direct database connection.
- This service is required only for standalone + first-party identity. The customer still connects no database and does not operate the service. This does not create a fourth customer storage choice.
- Delegated identity continues to use the customer's identity authority. Customer-owned database mode remains customer-controlled. MIS remains metadata/protocol storage only and is not promoted to identity authority.
- If the selected Metadusk state service is unavailable, the affected first-party stateful operations fail closed. No process-memory, MIS, customer database or alternate provider fallback is allowed.
- The service is not implemented or production-qualified. This ADR authorizes architecture evaluation only; it does not authorize provisioning, code, routes, IAM, secrets, key creation or deployment.

### Proposed responsibility split

| Concern | DII | Metadusk identity-state service | MAS | MIS |
|---|---|---|---|---|
| Identity policy and lifecycle decisions | Owns | Executes durable state transitions requested under DII policy | Consumes status/assurance as needed | No authority |
| Identity record and registration idempotency | Owns domain semantics and API | Stores and atomically enforces durable records/references | Calls DII registrar | No authority |
| Proofing/verification decisions and evidence references | Owns decisions and references | Stores approved decision/status metadata only; no raw evidence payloads by default | No authority | No authority |
| Password verifiers, passkeys, MFA factors | No | No | Owns | No |
| Authentication challenges, sessions, refresh tokens, token issuance/JWKS | No; consumes authentication context | No | Owns | No |
| Identity audit history | Defines events and authorization | Durable, tenant-isolated identity event history | MAS owns its authentication audit events | No identity audit authority |
| Metadata/protocol storage | Uses approved interfaces | Not a general metadata API | Owns MAS authentication state | Stores only approved non-secret metadata/protocol state |

The service must not become a password store, credential vault, session store, MFA store, token issuer, generic customer metadata API, or MTS evidence store.

### Candidate database assessment — official AWS documentation checked 2026-12-17

**Leading candidate for detailed qualification: Amazon Aurora PostgreSQL.** The current DII repository has PostgreSQL migration/integration-test assets, and its optional customer metadata schema demonstrates tenant-scoped Row-Level Security (RLS). However, the inspected first-party identity migrations are a legacy global schema: the identities table has no tenant_id column, uses globally unique normalized email, stores password_hash, and the inspected core tables do not establish tenant RLS. They are not a tenant-safe schema to reuse for the new service. Aurora PostgreSQL retains the full PostgreSQL feature surface, including native RLS and transactional relational constraints, making it the lowest-risk engine family for a newly designed tenant-aware schema—but the tenant model, RLS policies, composite keys, data separation and MAS credential split must be designed and independently tested from first principles. It is single-writer across Regions; Global Database is a disaster-recovery/read-scaling feature, not active-active multi-region identity writes. Validate failover, connection recovery, backups/PITR, RLS enforcement and cost before selection.

**Credible alternative: Amazon RDS for PostgreSQL.** It offers standard community PostgreSQL compatibility and portability with the same relational constraints/RLS model. It may be preferable if lower initial operating cost and portability outweigh Aurora's managed storage/availability characteristics. Compare Multi-AZ failover, instance sizing, connection management, backup/restore and operational burden using a workload model.

**Aurora DSQL — not the current leading choice.** It offers distributed PostgreSQL-compatible ACID transactions and strongly consistent multi-region capability, but AWS documents that RLS is not currently supported. DII's existing tenant isolation design relies on PostgreSQL RLS patterns. DSQL also uses optimistic concurrency control, fixed Repeatable Read isolation, a 3,000-row-per-transaction DML limit, and separate DDL/DML transactions. Reconsider only if DII proves equivalent tenant isolation without RLS and implements/test-retries serialization conflicts. Its multi-region write capability does not outweigh this present security/compatibility gap.

**DynamoDB — challenger, not preferred.** DynamoDB transactions provide atomic all-or-nothing multi-item writes, but have limits (100 unique items and 4 MB per transaction) and do not provide cross-Region transactions for Global Tables. The DII model is relational and already uses PostgreSQL migrations, constraints and RLS. A DynamoDB design would require explicit access-pattern modelling and a new tenant-isolation proof; do not choose it solely for scale assumptions.

No cost, region, capacity, availability target or service tier is selected. Do not estimate production cost until request volume, identity count, retention, read/write mix, backup window and recovery objectives are defined.

Official references:
- Aurora PostgreSQL: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.AuroraPostgreSQL.html
- Aurora PostgreSQL availability and backup recovery: https://docs.aws.amazon.com/rds/latest/auroraextendedcontent/aurora-features-availability.html
- Aurora DSQL PostgreSQL compatibility and transaction limits: https://docs.aws.amazon.com/aurora-dsql/latest/userguide/working-with-postgresql-compatibility-migration-guide.html
- Aurora DSQL view/RLS limitation: https://docs.aws.amazon.com/aurora-dsql/latest/userguide/create-view.html
- DynamoDB transactions and constraints: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transactions.html and https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html

### Required service boundary and transaction semantics

The preferred shape for evaluation is:

`DII Identity Core (stateless API / policy)` → `authenticated Metadusk identity-state API` → `one selected durable relational authority`

The exact hosting account, network, region, API path, mTLS certificate issuer, service identity, key custody and database product remain unselected. Reuse of the approved DII–MAS Ed25519 message-signature profile is a candidate pattern only; it does not automatically authorize trust roots, certificates, endpoints or key provisioning for this new service.

The state API must expose narrowly scoped operations rather than a generic SQL or key/value proxy. Do not reuse the existing first-party migration schema as-is: it is not tenant-scoped, contains password/session/MFA/OAuth material that belongs outside this service under the DII–MAS boundary, and lacks the target tenant-RLS contract. A new tenant-aware schema and migration lineage are required. It must provide:
- tenant-scoped identity creation/read/update/status/revocation and recovery operations;
- unique reservation of `(tenantId, clientId, registrationRequestRef)`;
- canonical request-content binding, exact retry returning the same canonical references, and changed-content conflict without disclosing existing references;
- duplicate-identity detection without account enumeration;
- atomic commit of identity record + registration reference + corresponding identity audit event;
- cross-instance concurrency and restart recovery;
- privacy export/deletion, retention and deletion-exception semantics;
- health/readiness that proves the selected authority is reachable and correctly bound to the active profile.

The initial implementation should prefer one transactional database authority. Do not add a separate DynamoDB/S3 audit witness by default. Evaluate append-only audit permissions, hash-linked event records, independently protected backups, control-plane audit and key custody in the threat model. Add a separate witness only if an independent reviewer demonstrates that the threat cannot be met within the selected authority and backup/control-plane separation.

### DII–MAS registration is a cross-service workflow, not one database transaction

The DII state authority can atomically commit DII identity state, but it cannot atomically commit MAS's credential repository. There is no distributed transaction between the services. MAS still has no approved durable production credential adapter.

Before wiring registration, define and test a recoverable idempotent workflow. At minimum:
1. MAS durably records an enrollment intent and canonical request digest under its tenant/enrollment reference before calling DII.
2. MAS calls the credential-free DII registrar using the same `registrationRequestRef` on every retry.
3. DII atomically creates or recovers the same identity references and detects changed-content reuse.
4. MAS commits its password verifier/credential record and enrollment completion atomically in MAS-owned persistence.
5. A crash at every boundary is recoverable by retrying the same enrollment reference; duplicate credentials and duplicate identities are impossible.
6. Authentication remains unavailable until the MAS credential commit is complete. The contract must define whether DII has an explicit pending/active lifecycle transition or whether MAS gates activation independently. The current v0.1 response statuses do not by themselves define this cross-service completion state.

This sequence is a design requirement, not an approved API or implementation. Do not route MAS into the legacy password-bearing `POST /v1/identities` endpoint. Do not implement delegated MAS registration until a separate customer-authoritative protocol is approved.

### Remaining decisions and exit gates

- Confirm the external service's product name, operator, data controller/processor responsibilities and customer-facing availability contract.
- Select the single database product only after a migration/schema compatibility spike and concurrency/failure tests.
- Define tenant partitioning, encryption, key custody, access control, RLS/least privilege, backup/restore, DR, data residency, retention/deletion, RPO/RTO, availability and operational ownership.
- Define the versioned state API and DII–MAS enrollment state machine; prove atomic registration and crash recovery.
- Define audit integrity and recovery without assuming a second state authority.
- Adapt the standalone/first-party runner to execute against the real service and emit the shared 18-check evidence. The six-profile gate remains closed until all required cells pass.
- Obtain independent security review and address findings before implementation approval or production use.
- Obtain separate explicit approval before provisioning infrastructure, changing IAM/secrets, implementing runtime code, enabling routes or deploying.

### Logical data model and atomic registration boundary (design proposal; not a schema)

The first implementation spike should validate the following logical records without committing table names or physical partitioning:

- **Identity:** tenant-scoped principal/subject references, lifecycle status, approved profile attributes, normalized identifier lookup token, timestamps and version.
- **Registration request:** tenant + client + request reference, protected canonical-content binding, processing/result state, principal/subject references and timestamps. Enforce a unique key across tenant/client/request reference.
- **Identity audit event:** tenant-scoped event identifier, actor/service context, event type, subject reference, minimal structured metadata, event time and integrity linkage. Append within the same transaction as the identity transition.
- **Relationship:** tenant-scoped organization/principal relationship and lifecycle, only where the DII identity domain owns the relationship.
- **Proofing decision reference:** decision status, verifier/provider reference, policy version and minimal evidence reference/retention metadata. Raw documents, biometrics and provider payloads remain outside this service.

The request-content binding must use a canonical, versioned representation. Do not persist a plain unsalted hash of normalized email or other low-entropy personal data as a privacy shortcut; the design must assess a keyed digest, key rotation and deletion implications. Duplicate detection must be tenant-scoped and must never disclose whether an identity exists in another tenant.

For a successful registration, one database transaction must:
1. reserve or validate the unique tenant/client/request reference;
2. compare the canonical request-content binding on a retry;
3. enforce the tenant-scoped duplicate-identity rule;
4. create the identity record and its initial lifecycle state;
5. commit the registration result/reference binding; and
6. append the corresponding identity audit event.

A same-content retry returns the original result. A changed-content retry returns conflict without disclosing existing references. Concurrent requests must produce one winner; all losing requests must resolve deterministically to the committed result or conflict. A process restart or service-instance change must not change the outcome.

### Proposed DII–MAS enrollment state machine (requires a new versioned protocol decision)

The existing v0.1 contract does not define the cross-service activation boundary. A safe candidate is a recoverable saga, not a distributed database transaction:

1. **MAS PREPARED:** MAS durably records the enrollment reference and canonical request digest before sending the DII request. No credential is usable yet.
2. **DII PENDING_CREDENTIAL:** DII reserves the registration reference and creates a non-authenticatable pending identity in one transaction. Exact retries return the same pending identity references.
3. **MAS CREDENTIAL_COMMITTED:** MAS stores the password verifier/credential and changes its enrollment record atomically in MAS-owned persistence. Credentials remain unusable until DII confirms activation.
4. **DII ACTIVE:** MAS calls a versioned DII completion operation. DII atomically changes pending to active and appends the lifecycle audit event. Repeating completion is idempotent.
5. **MAS COMPLETE:** MAS marks the enrollment complete. Authentication is permitted only when both MAS credential state and DII identity status are active.

Crash recovery:
- Before step 2: retry the same MAS intent.
- After step 2 and before step 3: repeat the same DII registration request; it returns the same pending identity, then commit the MAS credential.
- After step 3 and before step 4: retry DII completion; no duplicate credential is created.
- After step 4 and before step 5: retry completion/read status and mark MAS enrollment complete.
- Any changed payload under the same enrollment reference is rejected as conflict. No automatic destructive compensation should delete an identity or credential after an ambiguous network failure; reconciliation must use the same stable references and explicit lifecycle transitions.

This proposal likely requires a new DII–MAS contract version with explicit pending/active semantics and an idempotent completion operation. It is **not** part of v0.1 and is not approved for implementation. The MAS credential repository remains a separate durable authority and separate qualification gate. Do not activate a credential or issue an authentication session while the DII identity is pending or revoked.




## Reference architecture elaboration — 2026-12-17

The companion design document [DII standalone first-party identity-state service — reference architecture](DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-REFERENCE-ARCHITECTURE.md) elaborates the candidate tenant-aware logical model, PostgreSQL RLS and database-role controls, atomic registration/idempotency semantics, lifecycle and append-only audit model, DII–MAS boundary, conceptual service capabilities, privacy/key custody, backup/restore/DR, operational separation and qualification gates.

It is a design proposal only. It does not select Aurora PostgreSQL or another engine, specify SQL migrations or endpoint paths, approve a service-channel trust profile, or authorize implementation/provisioning. The MIS + first-party profile remains explicitly outside its scope and unresolved.


## Logical schema specification — 2026-12-17

The companion [DII first-party identity-state logical schema specification](DII-FIRST-PARTY-IDENTITY-STATE-LOGICAL-SCHEMA-SPECIFICATION.md) defines the proposed tenant-aware logical relations, attribute dictionary, key/foreign-key/index inventory, tenant isolation and DB privilege contract, atomic registration and lifecycle transaction semantics, and privacy/key-rotation qualification gates.

It remains engine-neutral and is not physical DDL, a migration or implementation approval. Exact identity attributes, identifier uniqueness scope, lifecycle enums, organization authority, audit integrity, privacy retention, service binding authority and physical engine remain open.


## Conformance specification — 2026-12-17

The companion [DII standalone first-party identity-state service conformance specification](DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-CONFORMANCE-SPECIFICATION.md) defines the proposed qualification evidence for tenant isolation, registration atomicity/idempotency, lifecycle/revocation, audit integrity, privacy/deletion, resilience, recovery, DII–MAS cross-service reconciliation and operational controls.

It is a testable acceptance-criteria proposal only. It does not implement a runner, define endpoint paths, approve the proposed pending/active saga, select an engine or topology, or authorize infrastructure, migrations, runtime changes or production use. Qualification must execute against the real selected service/database and production-equivalent roles; mocks, memory stores and green CI alone are insufficient. MIS + first-party remains unresolved and excluded.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. The selected implementation uses private Aurora subnets and a private IAM-authenticated API Gateway endpoint; the state Lambda accesses Aurora through RDS Data API. DII Identity Core remains database-free and has no database credentials or direct database connection. The detailed selected topology and security baseline are in [ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This selection does not finalize the DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment intent persistence, privacy/retention, or operational recovery contracts. It does not qualify production use, authorize live provisioning or deployment, extend the service to MIS + first-party, or change MAS/MIS/MTS ownership. The new service implementation is under review in feature branch `feat/dii-aurora-identity-state-authority`; all runtime and infrastructure changes remain subject to exact-head CI, independent security/privacy review and deployment gates.
