# MTS minimal-persistence policy and Persona production transition

**Decision status:** owner-approved policy direction, 2026-12-15.  
**Implementation status:** not implemented.  
**Production status:** verification remains disabled. This document does not authorize a production deployment, provider activation, country-route activation, or processing of live identities.

## 1. Decision

MTS may move from its former strict no-persistence architecture to a narrowly scoped, data-minimized persistence model so that Persona-backed verification can be operated with durable result retrieval and auditable decisions.

The service remains headless and provider-neutral. Persistence is limited to verification transaction metadata, normalized outcomes and the minimum audit evidence required to operate, secure, investigate and demonstrate the service. It is not a document repository, identity profile store, customer identity database or general-purpose event warehouse.

## 2. Permitted retained record

A verification record may contain only:

- A random MTS verification record ID.
- Tenant identifier, subject to tenant isolation and access controls.
- A tenant-scoped keyed HMAC of the customer's opaque subject reference; never the raw reference.
- Product ID, verification kind, country code and requested assurance level.
- Selected internal provider-adapter key (not provider credentials).
- Normalized terminal or in-progress status from a fixed allowlist.
- Allowlisted normalized reason codes; no provider free text.
- Created, updated, completed and expiry timestamps.
- Version identifiers for the country policy, coverage decision, request contract and adapter configuration.
- Minimal consent evidence: consent purpose/scope, policy version, capture timestamp and the customer's opaque consent reference or keyed digest. Do not retain the full consent form or unrelated personal data.
- A tenant-scoped idempotency-key digest and request/correlation ID where needed to prevent duplicate processing and support retrieval.
- Minimal security/audit metadata: service action, tenant, authorized integration principal, timestamp, outcome and immutable record reference.

The exact schema must be versioned, allowlisted and validated at the persistence boundary. Unknown fields must be rejected. Provider output must be normalized before it can reach persistence.

## 3. Prohibited retained data

MTS must not persist:

- Passport, national ID, driver's licence or other identity-document images/files, scans, OCR text, MRZ, barcodes or extracted document fields.
- Selfies, face images, biometric templates, liveness video/audio or biometric measurements.
- Raw Persona Inquiry, Workflow Run, API or webhook request/response bodies; raw provider errors or free-text reason strings.
- Provider API keys, access tokens, signing secrets, encryption keys or other credentials.
- Names, dates of birth, addresses, phone numbers, email addresses, government identifiers or customer account credentials unless a separately reviewed product requirement and explicit owner approval authorize a narrowly defined field.
- Full customer request bodies, uploaded evidence, parser buffers, callback bodies or unrestricted HTTP headers/query strings.
- Data belonging to another tenant or an integrator's underlying user/session/organization database.

Identity evidence and raw provider payloads remain transient in memory for the request/provider interaction and must be excluded from logs, traces, metrics, crash reports, queues, backups and analytics. Best-effort memory clearing remains required where practical; it is not represented as guaranteed physical erasure.

## 4. Purpose limitation and retention

Each retained field must have a documented purpose, access role and deletion rule. Retention must be configured by record class and jurisdiction, with automated expiry and verifiable deletion from primary stores and backups under a documented backup-expiry schedule.

**No retention duration is approved by this decision.** Before production activation, Privacy/Legal and the service owner must approve the retention schedule for each launch jurisdiction and product, including any statutory or contractual minimum/maximum, deletion exceptions, legal holds and backup expiry. Do not copy the 90-day operational-log lifecycle onto verification records; those are different data classes.

Records must be deleted or irreversibly anonymized when their approved retention period expires, subject to documented legal holds. A deletion request must not be reported complete until all in-scope copies and scheduled backup expiry are accounted for.

## 5. Storage and security boundary

- MTS persistence is a dedicated MTS-owned boundary, separate from DII identity state, TradeMate/customer databases, provider systems, operational logs and release artifacts.
- No database technology, cloud resource, region, account, schema or production credential is selected or authorized by this policy. These require a separate architecture and cost review.
- Use TLS in transit and strong encryption at rest with managed key custody and rotation. Do not place keys in source, images, logs or ordinary application configuration.
- Enforce tenant isolation in the application and storage layer; use least-privilege service identities, separate migration/runtime roles, audited administrative access and restricted backup access.
- The application role may access only the required MTS tables/operations. Administrative, migration and retention jobs use distinct identities.
- Persistence must use parameterized operations, bounded payloads, strict schema validation, transaction-safe idempotency and explicit timeouts.
- Do not use the persistence store as a cache for evidence, provider payloads or unbounded provider state.
- Data stores, backups, replicas, exports and support tooling are all in scope for the same data classification and retention rules.

## 6. Persona workflow handling

Persona is the initial provider. Its production adapter must be separately qualified against the exact approved Workflow ID/version, Inquiry Template, country/product mapping, evidence mapping and partner-admin approval evidence.

MTS may retain only the normalized MTS result and the minimum provider-independent metadata described above. Persona Inquiry IDs, Workflow Run IDs, provider response bodies and provider-specific free text must not be stored in durable MTS records. If a short-lived provider reference is technically necessary to complete polling/callback processing, it must be encrypted, purpose-bound, tenant-bound, access-restricted, have a short explicit TTL and be deleted immediately after completion or expiry. Its use and TTL require security review.

Raw identity evidence may be transmitted to Persona only as required by the approved verification workflow and provider contract; MTS must not retain it. Provider-side retention, subprocessors, processing locations, deletion, incident notification and contractual terms require documented qualification and privacy/legal approval before live use.

Smile ID remains excluded from this initial production transition. Do not enable its adapter, routes, dependencies or credentials as part of this work.

## 7. API and lifecycle requirements

- Return a random MTS verification ID; retrieval must require tenant authentication and enforce tenant ownership on every request.
- Persist only normalized status/outcome fields. Never expose raw Persona IDs, provider status strings, exception details or provider payloads through the customer API.
- Define explicit state transitions, retry rules, timeout/cancellation behavior and terminal-state semantics.
- Make request creation idempotent using a tenant-scoped digest; do not persist raw idempotency secrets.
- Ensure webhook/callback authentication, signature verification, replay defense and deduplication are designed against durable state. Do not assume process-local memory provides cross-instance replay protection.
- Do not acknowledge durable acceptance until the required record and transaction state are committed.
- Define customer deletion, retention expiry, legal hold and operator correction procedures. Changes to verification decisions must be append-only/auditable rather than silently overwriting history.
- Logs and traces carry only a random request ID and non-sensitive operational codes. Do not include tenant subject references, provider IDs, request URLs with query strings, documents or provider error text.

## 8. Required implementation sequence

1. **Policy and data map:** versioned record schema, data-flow inventory, controller/processor roles, purpose/necessity assessment and jurisdiction-specific retention schedule.
2. **Storage architecture:** select and cost the dedicated MTS store, region, encryption/key custody, backup/restore, tenant isolation, IAM, migrations and deletion/expiry mechanism. No production resource is created by this document.
3. **Persistence adapter:** implement an explicit repository interface and production-grade adapter; keep unit tests on ephemeral test stores. No implicit in-memory fallback in production.
4. **Lifecycle and API:** implement durable status retrieval, idempotency, async state transitions, callback replay protection, cancellation and deletion.
5. **Persona integration:** qualify production credentials and exact workflow configuration without exposing secrets; prove normalized-only persistence using synthetic evidence and provider test facilities.
6. **Security and privacy validation:** test tenant isolation, injection, authorization, replay, concurrency, retries, expiry, deletion, backup expiry, incident response and data leakage. Complete privacy/legal and provider-contract approval.
7. **Production acceptance:** freeze source SHA, image digest, SBOM, configuration and country/product routes; complete operational, recovery and rollback acceptance. Only then obtain separate written authorization for production deployment and a separately scoped Persona/country/product activation.

## 9. Explicit non-goals and stop conditions

This decision does not authorize:

- Immediate changes to production runtime flags, secrets, IAM, AWS, Cloudflare, Worker bindings, tunnel, DNS, routes or databases.
- Immediate Persona production credential use, live provider calls, country/product activation or processing of real customer identities.
- Storing identity documents, biometric data, raw provider payloads or full customer profiles.
- Enabling Smile ID or bringing TradeMate into the initial MTS launch.
- Changing DII architecture or data handling.
- Merging implementation PRs or bypassing required CI, independent review or release gates.

The existing production verification gate remains closed until the implementation and acceptance sequence is complete. The current HTTP 503 must not be removed by a configuration-only bypass.
