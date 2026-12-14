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
