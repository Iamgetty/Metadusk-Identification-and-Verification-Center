# ADR: Metadusk-operated durable identity authority for standalone first-party DII

- **Status:** Accepted direction in principle; architecture selection pending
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
