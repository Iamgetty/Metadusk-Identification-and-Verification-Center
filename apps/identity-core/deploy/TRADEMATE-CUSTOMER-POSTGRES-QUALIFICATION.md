# TradeMate customer-owned PostgreSQL qualification

This is the customer-owned Choice 2 integration. TradeMate retains database, account and migration ownership. DII never applies TradeMate migrations or writes customer schema changes.

## Required migration sequence

The customer database must have TradeMate migrations 063–067 applied through TradeMate's own reviewed migration process. Migration 067 adds a customer-administered role-to-tenant mapping and row-level security policies for:

- `customer_identity_metadata`
- `customer_identity_oauth_consents`
- `customer_identity_oauth_pending`
- `customer_identity_oauth_codes`
- `customer_identity_oauth_issued`
- `customer_identity_oauth_revoked`

The dedicated `trademate_identity` runtime role can read only its own tenant mapping and cannot change it. RLS policies scope every listed table to that mapping. The rate-limit counter table remains inaccessible directly to the runtime role and is accessed only through its narrowly granted security-definer function.

After applying migration 067, the customer database administrator must provision the mapping using the exact tenant identifier configured in DII:

```sql
INSERT INTO trademate_private.customer_identity_tenant_access (db_role, tenant_id)
VALUES ('trademate_identity', 'YOUR_CONFIGURED_DII_TENANT_ID');
```

Do not grant DII runtime privileges to insert, update or delete this mapping. Do not use a shared application or database-owner role as the DII runtime login.

## Qualification performed by DII

The metadata adapter's read-only health probe now requires:

- TLS is active on the connected PostgreSQL backend; the adapter still requires CA and hostname verification (`verify-full`).
- `current_user` is `trademate_identity`, and both the runtime role and login role are non-superuser, non-owner and cannot bypass RLS or create roles/databases.
- No broad `pg_read_all_data` / `pg_write_all_data` membership or direct access to TradeMate user credential, MFA, session or rate-limit tables.
- The role-to-tenant mapping matches the configured DII tenant and is read-only to DII.
- All six metadata/OAuth tables have RLS enabled and the expected tenant-isolation policy.
- TradeMate migration records 063–067 exist, and migration 067 has a SHA-256 checksum record.

The current TradeMate migration ledger predates checksum recording. Existing 063–066 rows are legacy name-only records; migration 067 introduces SHA-256 checksums for new migrations. The qualification pins migration 067's exact SHA-256 (`6eb2ba8ecfd1f3fd41ad23f28c1b33b09c8a8402c805814efe5a9b3dcf0e6528`) and verifies it against the database ledger. It does not claim historical checksums for 063–066. Structural and runtime RLS checks remain mandatory.

## Real database test

TradeMate includes `npm run test:dii-customer-rls`. It is deliberately isolated: set `DII_CUSTOMER_RLS_TEST_DATABASE_URL` to a loopback PostgreSQL database whose name includes `test`, `testing` or `ci`. The script refuses generic `DATABASE_URL`, remote hosts and production-like database names. It creates synthetic tenants and a temporary login role, verifies cross-tenant reads/writes are blocked, verifies the role cannot change its tenant mapping, and restores any prior mapping.

No production migration or provider activation is authorized by this document.


## DII adapter qualification against an isolated customer staging database

The disposable TradeMate migration test is necessary but not sufficient. The next gate is a real, isolated staging endpoint administered by the customer. The DII operator must receive a dedicated, non-owner login restricted to the `trademate_identity` role, a CA certificate and the exact DNS hostname used for TLS verification. Do not use a production database URL or a database-owner credential.

Run from the DII repository root after the customer has completed the migration and role mapping above. Store connection details in a protected environment file or secret manager; do not paste credentials into chat, commit them, print them or put them in command-line arguments.

Required environment for the existing full metadata/OAuth-state conformance runner:

- `NODE_ENV=staging`
- `IDENTITY_ALLOW_CONFORMANCE_WRITES=true` (explicit approval for synthetic writes in the isolated staging tenant only)
- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE` set to the absolute path of `apps/identity-core/src/trademate-postgres-metadata-store.mjs`
- `IDENTITY_CUSTOMER_TENANT_ID` set to the reserved staging tenant ID `mdi-conformance-<environment>`
- `IDENTITY_CONFORMANCE_TEST_IDENTITY_ID` set to a tenant-bound synthetic identity of the form `mdi_ext_<base64url(tenant)>.<base64url(synthetic-subject)>`
- `IDENTITY_CONFORMANCE_TEST_CLIENT_ID` set to a dedicated `mdi_app_conformance_<suffix>` client ID
- `TRADEMATE_IDENTITY_DATABASE_URL` supplied from the customer secret manager
- `TRADEMATE_IDENTITY_PGSSLROOTCERT` set to the absolute path of the customer CA certificate
- `TRADEMATE_IDENTITY_PGSSL_SERVERNAME` set to the certificate DNS name
- `TRADEMATE_IDENTITY_PGSSLMODE=verify-full`

Then execute:

```sh
node apps/identity-core/scripts/run-customer-metadata-conformance.mjs
```

The command runs the metadata/OAuth-state store and registry suites, including consent/state/code single-use, expiry, PKCE/nonce binding, token revocation, application/service-identity registry operations, tenant isolation and cleanup. A non-zero exit is a failed qualification. Preserve the redacted JSON report and CI invocation metadata; never preserve raw credentials, tokens, connection strings or provider exception output.

The DII adapter health probe must independently pass TLS verify-full, login/runtime role restrictions, tenant mapping, six-table RLS and migration/checksum checks. Do not treat a successful conformance report as proof of backup/restore, disaster recovery, production availability or independent evidence authentication.

**Current status:** no customer staging endpoint or CA was supplied to this run. The qualification command is documented but has not been executed against a customer-controlled database. No database connection or migration was made by DII.
