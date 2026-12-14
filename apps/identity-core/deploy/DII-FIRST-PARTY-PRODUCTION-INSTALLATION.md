# First-party production installation

This profile runs Metadusk as the identity authority. DII owns registration, password authentication, email verification, MFA, recovery, sessions, OAuth/OIDC state, revocation and account lifecycle. It is a production runtime profile, not a production release approval.

## Persistence and ownership

- Use a dedicated customer-owned PostgreSQL database for this DII installation.
- The customer controls database credentials, migration approval, backups, retention, network policy and availability.
- Use a separate migration role for schema changes and a non-owner runtime role for the running service.
- The runtime accepts only `IDENTITY_CUSTOMER_DATABASE_URL`; do not set `DATABASE_URL` or `IDENTITY_DATABASE_URL`.
- Runtime startup calls the least-privilege role check and read-only migration/checksum verification. It never migrates the customer database.
- PostgreSQL TLS certificate verification is enabled for remote databases by the bundled PostgreSQL adapter. Do not include connection-string options such as `sslmode`, `sslrootcert`, `sslcert`, `sslkey` or `sslpassword`; these can override driver TLS settings. Configure a private CA with `IDENTITY_POSTGRES_SSL_CA_FILE` (or the protected inline CA setting) and, when needed, `IDENTITY_POSTGRES_SSL_SERVERNAME`.

## Customer-controlled migration procedure

1. Review the versioned SQL files in `apps/identity-core/migrations/` as part of the customer's change-control process.
2. Back up the database and apply the ordered migration bundle using the customer's approved migration role. The repository's explicit `npm run migrate` command is an operator-invoked migration utility; if used, run it as a separate controlled migration job with `DATABASE_URL` set only to the migration-role connection. Never place that migration credential in the DII runtime environment.
3. Confirm that the migration history table contains the complete versions and matching checksums for the release.
4. Configure `IDENTITY_CUSTOMER_DATABASE_URL` with the restricted runtime role. The runtime must not own the database, public schema, or application objects, must not be a superuser, and must not bypass RLS.
5. Start DII only after the schema has been independently reviewed and applied. Startup verifies migration versions and checksums without writing to the schema.

Do not enable automatic migration. `IDENTITY_AUTO_MIGRATE=false` is mandatory.

## Required production dependencies

- **Signing:** `builtin:aws-kms`, using pre-provisioned, enabled Ed25519 KMS keys. The runtime role receives only the required signing and public-key inspection permissions. Configure active and verification key IDs and keep signing keys in the approved tenant namespace.
- **Rate limiting:** `builtin:postgres`, using the runtime's injected customer database pool. Configure a tenant-bound HMAC key; no process-local fallback is permitted.
- **MFA:** provide a 32-byte base64url encryption key through an owner-only secret file. Do not commit or log it.
- **Email:** `builtin:cloudflare-relay`, with a health-checked relay and the DII AWS workload OIDC signing configuration. Email delivery is required for verification and account recovery.
- **Runtime:** Node.js 24+, HTTPS issuer and audiences, health checks, private origin/network policy, graceful shutdown and production release approval.

## Release gate

The example environment file is deliberately non-deployable. Replace placeholders through the approved secret/configuration process, complete database, signer, email, rate-limit, MFA, recovery and cross-instance qualification, and obtain explicit release approval. Set `IDENTITY_PRODUCTION_RELEASE_APPROVED=true` only as part of that approved release.

This profile does not authorize changes to AWS, Cloudflare, DNS, tunnels, Workers, routes or live identity traffic. Infrastructure activation and production rollout require separate explicit approval.
