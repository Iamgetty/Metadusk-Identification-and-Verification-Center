# DII built-in MAS PostgreSQL evidence trust adapter

**Status:** implementation and synthetic provider tests; no MAS database endpoint, CA, client certificate, read-only role or production trust key is connected.

## Runtime selection

Set `IDENTITY_MAS_SUBJECT_TRUST_MODULE=builtin:mas-postgres-evidence` to load the DII-owned verifier. The provider is loaded independently of DII's own storage mode. It creates a separate PostgreSQL pool to the MAS-owned evidence database and is not pointed at DII's identity database.

Required environment variables:
- `IDENTITY_MAS_EVIDENCE_DATABASE_URL` — PostgreSQL URL for a dedicated MAS evidence-reader role;
- `IDENTITY_MAS_EVIDENCE_DATABASE_CA` — trusted database server CA PEM;
- `IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_CERT` — DII client certificate PEM;
- `IDENTITY_MAS_EVIDENCE_DATABASE_CLIENT_KEY` — DII client private key PEM.

TLS overrides in the URL are rejected. The pool requires server certificate verification and a client certificate/key pair, sets `default_transaction_read_only=on`, wraps every evidence/key query in an explicit `BEGIN READ ONLY` transaction, bounds connection and statement timeouts, and uses a dedicated application name. The provider closes its pool during DII graceful shutdown.

## Read-only qualification

The health check requires all three MAS evidence tables:
- `mas_auth.dii_tenant_organisation_bindings`;
- `mas_auth.dii_subject_link_evidence`;
- `mas_auth.dii_evidence_signing_keys`;
- `mas_auth.dii_evidence_kms_key_bindings` and `mas_auth.dii_evidence_kms_key_binding_admin_events` must exist but remain completely inaccessible to the DII reader role.

It also verifies:
- the database session default is read-only;
- the active transaction is read-only;
- the role has SELECT on the three public evidence/key tables;
- the role has no INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER or REFERENCES privileges on those three tables;
- the role has no SELECT or other privileges on either private KMS ARN mapping table or its admin-event table;
- the role has USAGE but not CREATE on schema `mas_auth`, and no CREATE privilege on any non-system schema;
- the role has no CREATE privilege on the database;
- the role is not a superuser, RLS-bypass role, role creator, database creator or replication role.

A missing table, unavailable database, incomplete TLS identity or excessive privilege makes provider health false. DII's PostgreSQL tenant/subject resolver uses this health check before releasing an active subject mapping.

## Independent verification

The DII adapter independently reconstructs canonical MAS evidence payloads and verifies Ed25519 signatures. It resolves public keys only by exact MAS service identity, tenant, authority, evidence purpose and key ID. Active and retired keys can verify existing evidence; revoked, expired, future-dated, substituted, tampered or unavailable keys/evidence fail closed. Tenant-binding and subject-link purposes remain separate.

The provider exposes the exact contract expected by DII's existing trusted subject-authority loader:
- `verifyTenantBindingEvidence`;
- `verifyTenantBindingEvidenceHealthCheck`;
- `evidenceVerifier.verifyMasSubjectLink`;
- `evidenceVerifier.healthCheck`;
- `healthCheck` and `close`.

It has no issuance, revocation or database-write API. MAS retains exclusive ownership of evidence administration and key lifecycle.

## Validation boundary

Tests cover TLS configuration, read-only privilege checks, canonical Ed25519 verification, purpose-separated keys, revoked evidence/key rejection and graceful pool close. The identity-core CI suite also creates a disposable PostgreSQL reader role, grants SELECT only, verifies the adapter's real SQL and confirms the role cannot update evidence. This CI database uses a local test-only connection wrapper that does not exercise production TLS. These tests do not qualify a live MAS database endpoint, production CA/client certificate, least-privilege role, network path, production key registry or operator evidence. No migration, secret, key, database role, deployment or infrastructure change is performed by this source change.
