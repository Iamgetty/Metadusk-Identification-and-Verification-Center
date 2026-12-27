# Customer-owned PostgreSQL proofing decisions

DII's customer-owned PostgreSQL profile persists proofing decisions without creating a DII shadow identity or changing the customer's account lifecycle authority.

## Ownership and data boundary

- The customer remains authoritative for the subject record and active/suspended/closed lifecycle.
- DII stores a tenant-scoped subject reference, proofing decision, issuer, assurance level, evidence reference, SHA-256 evidence digest, version and minimized audit receipt.
- Source evidence and identity documents remain with the customer or its selected proofing provider.
- MAS credentials, authenticators, MFA/recovery, sessions, tokens, signing keys and JWKS are not stored by this adapter.
- The adapter does not create customer identities or write customer account records.

## Runtime contract

Construct `PostgresDiiProofingDecisionRepository` with the customer PostgreSQL pool and a required `assertSubjectActive({ client, tenantId, subjectRef })` callback. The callback must use the supplied transaction client to resolve and lock the subject row (for example, `SELECT ... FOR SHARE`) through the customer's authoritative identity/lifecycle schema, and return exactly `true` only for an active subject. The row lock must serialize proofing against a concurrent suspension or closure. It must not open another connection or perform network I/O. A missing, suspended, closed, ambiguous or unresolvable subject fails closed.

The adapter exposes `bindProofingDecision`, `getProofingDecision` and `healthCheck`. Writes serialize idempotency-key reuse and subject-version updates with transaction-scoped PostgreSQL advisory locks. The current version is compared with `expectedProofingVersion`; stale writers fail without changing the decision or audit history. The decision, audit receipt and idempotency result commit together.

## Schema and operations

Migration `0024_dii_proofing_decisions.sql` creates the decision, idempotency and audit tables. Customer operators apply the migration through their own change-control process. DII's customer-owned runtime verifies schema state read-only; it must not auto-apply customer migrations.

The synthetic PostgreSQL integration suite exercises concurrent first decisions, stale-version rejection, idempotent replay, changed-payload conflict and tenant separation. No live customer database is connected or migrated by this source change.
