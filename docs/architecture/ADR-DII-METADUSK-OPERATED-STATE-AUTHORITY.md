> **SUPERSEDED — NOT AN APPROVED ARCHITECTURE (owner decision 2026-12-16).** This 2026-12-15 proposal for a mandatory Metadusk-operated State Authority, Durable Object persistence and AWS audit witness was rejected. Do not deploy, configure, invoke, or use this ADR or its implementation as launch evidence. The current authority is [DII standalone identity architecture](../../apps/identity-core/deploy/DII-STANDALONE-PORTABLE-CREDENTIAL-ARCHITECTURE.md): exactly three customer-selected storage choices, no fourth mandatory authority, and the KMS signer is signing-only. This file is retained solely as historical decision history.

---

# ADR: Metadusk-operated DII State Authority

**Status:** Approved architecture profile; implementation exists; production qualification pending.  
**Scope:** DII only. This decision does not authorize changes to MTS, shared Workers, shared tunnels, shared routing, or live production traffic.

## Context

DII is an independent, native identity provider. It must not require a customer-owned database, a customer identity provider, MIS, or another external IdP to operate. DII's identity application remains database-independent and keeps signing private keys in its existing managed signing boundary.

The existing portable-credential implementation already defines the state-authority contract, lifecycle semantics, OIDC state operations, Merkle audit proofs, and an HTTP client adapter. Its memory-backed preview is not production-safe. The Cloudflare Durable Object implementation and shared-Worker MAS integration already exist in the repository and are deployed. The independent audit checkpoint witness implementation exists in source, but its AWS resources were not provisioned. Under the standing $0/month infrastructure constraint, do not create paid AWS witness resources or bypass the audit-witness gate; audited mutations and readiness must remain fail-closed until an owner-approved zero-cost design is qualified.

## Decision

Build a **Metadusk-operated DII State Authority** as a separately deployed service, with two trust-separated persistence planes:

1. **Primary identity state — Cloudflare Durable Objects (SQLite-backed).**
   - A deterministic Durable Object per DII tenant is the transaction boundary.
   - SQLite-backed Durable Object storage provides private, strongly consistent, transactional state for that tenant.
   - Persist credentials and status versions, one-time challenges, authenticator public-key/counter metadata, recovery/idempotency records, session/OAuth/OIDC state, consent state, and privacy-minimised audit events.
   - Challenge consumption, authenticator counter advancement, credential lifecycle changes, recovery, and OAuth single-use transitions must be atomic.
   - The Worker is a service-to-service API. It is not a public end-user identity provider and must never receive holder private keys, DII signing private keys, passwords, MFA seeds, or raw recovery secrets.
   - Partition by tenant; do not use one global Durable Object. Enforce per-tenant request and storage limits and expose explicit capacity/health signals.
   - No process-memory fallback. Missing or unhealthy durable storage fails closed.

2. **Independent audit witness — AWS DynamoDB conditional checkpoint + S3 Object Lock archive.**
   - A DII-only AWS witness API runs under a dedicated least-privilege role, separate from the Cloudflare Worker.
   - DynamoDB stores the latest per-tenant checkpoint and advances it with conditional compare-and-set on the expected prior tree size and root hash. A concurrent or stale writer must fail rather than fork or roll back the witness.
   - S3 stores checkpoint evidence under versioning and Object Lock retention. The witness stores checkpoint/proof material only—not identity records, credentials, raw audit payloads, or unnecessary personal data.
   - The witness verifies the DII checkpoint signature against an explicitly pinned DII public-key set before accepting an advance.
   - The witness API implements the existing `read`, `advance`, and `health` contract. The existing DII verifier remains responsible for Merkle inclusion and consistency verification before asking the witness to advance.
   - Cloudflare and AWS are separate provider/control-plane failure domains. The witness must not be implemented as another Durable Object in the same Cloudflare account and then described as independent.

## Contract integration

The implementation must satisfy the existing `PORTABLE_IDENTITY_CREDENTIAL_AUTHORITY_CONTRACT_VERSION` and every operation/guarantee in `apps/identity-core/src/portable-identity-credential-authority-contract.mjs`. The HTTP endpoint paths remain:

- `POST /v1/dii/portable-identity/healthCheck`
- `POST /v1/dii/portable-identity/{operation}`
- `POST /v1/dii/audit-witness/health`
- `POST /v1/dii/audit-witness/read`
- `POST /v1/dii/audit-witness/advance`

The service must preserve the existing bounded HTTPS, no-redirect, bearer-authenticated client contract. Service authentication is rotated through secret management and is never committed to source or plain-text configuration.

## Security and privacy requirements

- Strict tenant binding at routing, storage, query, idempotency, audit, and witness boundaries.
- Authenticated service-to-service access; no unauthenticated state mutation endpoints.
- Validate every operation payload against an explicit schema and size limit; reject unknown fields where feasible.
- Use cryptographically secure identifiers and challenges; never use `Math.random()` for security-sensitive values.
- Store only holder public keys and authenticator metadata. Never accept or persist holder private keys.
- Hash opaque state/code/token identifiers before persistence where the caller contract already supplies hashes.
- Enforce TTL/expiry at read and mutation time; scheduled cleanup is secondary, not the security boundary.
- Atomic idempotency across process restarts and retries.
- Audit events are privacy-minimised and append-only. Identity deletion must revoke first, erase eligible identity state, preserve only legally required and non-identifying audit evidence, and return an auditable deletion receipt.
- No secrets, credentials, proofing documents, raw recovery material, or full tokens in logs.
- Rate limits and abuse controls must be distributed, tenant-aware, and independent of process memory.

## Recovery, durability, and operations

- Enable and test Durable Object SQLite point-in-time recovery; Cloudflare documents a 30-day PITR window for SQLite-backed Durable Objects. PITR is not a substitute for a separate encrypted backup/export and restore exercise.
- Define encrypted export/backup, retention, restore ordering, and tenant-level recovery procedures before production qualification.
- The AWS witness checkpoint is monotonic: restore/recovery must never overwrite a newer witnessed checkpoint with an older value. A restored primary state must prove consistency from the latest witnessed checkpoint or remain read-only/blocked.
- Test fresh-process restart, object eviction/recreation, concurrent requests, multi-tenant isolation, service outage, network ambiguity, idempotent retry, and disaster recovery.
- Establish alerts for failed checkpoint advancement, stale checkpoint age, DO storage pressure, failed backup/export, and authority health degradation.
- Set explicit Durable Objects spending limits and monitor per-tenant storage/capacity. Do not promise unlimited per-object capacity.

## Delivery sequence

1. Implement the Cloudflare Worker and SQLite Durable Object with the full existing state-authority contract.
2. Implement the AWS witness API, DynamoDB conditional checkpoint advancement, S3 Object Lock archive, key pinning, and recovery-safe monotonic semantics.
3. Add contract, concurrency, restart, replay, lifecycle, OIDC, audit inclusion/consistency, rollback, privacy deletion/export, and fault-injection tests.
4. Add DII-only deployment definitions and least-privilege policies. Keep all resources isolated from MTS and shared routing.
5. Run full repository CI and DII-specific conformance on the exact candidate commit.
6. Preserve the already-deployed DII Worker, Durable Object namespace and shared-Worker service binding. Do not provision additional AWS resources or incur recurring cost under the $0/month constraint. Any new resource or deployment requires a separate approved cost and change plan.
7. Complete independent security/privacy assessment, restore drill, production image provenance, release approval, and public synthetic end-to-end qualification before cutover.

## Explicit non-goals

- No customer database or external IdP prerequisite.
- No MTS code, configuration, data, resources, IAM, routing, or deployment changes.
- No changes to the shared `metadusk-identity` Worker, shared tunnel, shared gateway, or existing production routes.
- No production deployment, live identity processing, public route cutover, or activation of the inactive DII tunnel as part of this ADR.
- No reuse of the previously published image as proof that later merged source is included.

## Evidence references

- Cloudflare Durable Objects SQLite storage: https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/
- Cloudflare Durable Objects limits: https://developers.cloudflare.com/durable-objects/platform/limits/
- AWS DynamoDB conditional writes: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/WorkingWithItems.html
- AWS S3 Object Lock: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
