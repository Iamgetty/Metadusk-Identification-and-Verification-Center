## Owner-approved standalone first-party state authority — 2026-12-17

Standalone + first-party DII will use the separately operated Metadusk identity-state service backed by Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1. Identity Core remains database-free and must call the service only through its private IAM-authenticated API. Identity Core must never receive the Aurora URL, password, driver, database role or direct database network access. MAS continues to own credentials, MFA factors, sessions and tokens. The service implementation is in [DII Identity-State Authority](../../services/identity-state-authority/README.md).

This README's legacy first-party PostgreSQL implementation notes describe historical code and are not the approved production boundary. MIS + first-party remains unresolved. A SigV4 client module now exists at `src/dii-identity-state-authority-client.mjs`, using the EC2 instance profile through IMDSv2 and the private API's endpoint-specific DNS. It is not yet wired into the production Identity Core runtime or registrar; its signing and authorization path requires independent security review. A credential-free application facade now exists at `src/identity-state-authority-service.mjs`; it exposes identity, organization, proofing and privacy operations without password fields. It is also not yet wired into production routes or the runtime. An internal MAS registration handler now composes a verified-request adapter with that facade; it fails closed before state writes if verification fails and rejects password-bearing payloads. It is not yet attached to an HTTP route; the RFC 9421/mTLS verifier remains a separately reviewed dependency. The new state service is not yet integrated into the Identity Core runtime or production-qualified; do not activate first-party production until the integration and launch gates pass.

# Metadusk Identity Core

First-party identity authority for Metadusk products and approved external applications.

## Organisation security and session administration

The organisation permission catalogue includes these security capabilities:

| Role | Security read | Security manage | Read sessions | Revoke sessions | Manage credentials | Read audit |
| --- | --- | --- | --- | --- | --- | --- |
| Owner | Yes | Yes | Yes | Yes | Yes | Yes |
| Admin | Yes | Yes | Yes | Yes | Yes | Yes |
| Developer | Yes | No | No | No | No | No |
| Member | Yes | No | Own sessions only | No | No | No |

Session administration is exposed through the authenticated identity API:

- `GET /v1/sessions` lists the authenticated identity's active sessions.
- `DELETE /v1/sessions/{sessionId}` revokes one of the authenticated identity's sessions.
- `GET /v1/organisations/{organisationId}/security/members/{identityId}/sessions` lists a member's active sessions. A member can use this only for their own identity; owners and admins can access active members in their organisation.
- `DELETE /v1/organisations/{organisationId}/security/members/{identityId}/sessions/{sessionId}` lets an owner or admin revoke an active member's session.

The session identifier is a one-way SHA-256 token digest, not a bearer session token. Session-list responses never return session credentials. Both organisation endpoints require active organisation membership and the corresponding least-privilege permission. Requests remain subject to the configured account-security rate limiter.

These endpoints do not create an audit-log store. The `audit:read` permission is a capability boundary only; audit-event persistence and retrieval must be implemented as a separate explicitly configured service rather than returning fabricated events.


## Optional customer-managed provider integrations

DII supports customer OIDC identity (authorization code + PKCE), customer-owned metadata/OAuth providers, remote Ed25519 signing and distributed rate limiting. DII's core remains database-free; customers may operate it without a database or explicitly connect a database-backed provider they own. No customer-specific integration is part of the DII launch profile. Redis/Valkey is used only where the customer explicitly configures distributed rate limiting. Provider configuration, schema ownership, required key tags, runtime environment variables and failure semantics are documented in [DII customer provider adapters](../../docs/providers/DII-CUSTOMER-PROVIDER-ADAPTERS.md). For customers whose identity authority is OIDC and whose metadata provider is a remote API, the built-in `builtin:remote-http` transport calls that customer's own durable metadata API; see [the HTTP protocol contract](../../docs/providers/DII-REMOTE-METADATA-HTTP-PROTOCOL.md) and the [delegated production environment template](deploy/identity-delegated-production.env.example).

OIDC login uses `POST /v1/oidc/authorize` followed by the configured provider callback at `GET /v1/oidc/callback`. In this mode password-based `POST /v1/sessions` is disabled. Durable OIDC state and encrypted upstream access-token sessions remain in the customer's configured metadata store; DII does not fall back to process memory.

The PostgreSQL metadata schema is provided at `apps/identity-core/sql/customer-metadata-store.sql` for customer-controlled application. Runtime startup never runs this schema. DII's database-free operating mode remains supported when the optional customer metadata provider is not configured.


## Durable first-party DII staging

The default DII mode remains database-free and the explicitly named ephemeral preview is non-durable. To run first-party DII with durable identity and account-security state, enable the separate staging-only profile:

- `NODE_ENV=staging`
- `IDENTITY_AUTHORITY=metadusk`
- `IDENTITY_STAGING_DURABLE=true`
- `IDENTITY_PERSISTENCE=postgres`
- `IDENTITY_DATABASE_OWNER=customer`
- `IDENTITY_CUSTOMER_DATABASE_URL=<customer-owned PostgreSQL URL>`
- For Amazon RDS, mount the regional AWS RDS CA bundle read-only and set `IDENTITY_POSTGRES_SSL_CA_FILE` to its absolute container path. The runtime rejects symlinks, writable/non-regular files and bundles larger than 1 MiB; certificate-chain and hostname verification remain enabled.
- `IDENTITY_AUTO_MIGRATE=false`
- `IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:aws-kms`
- `IDENTITY_KMS_TENANT_ID=<DII signing namespace owner>`
- `IDENTITY_KMS_KEY_NAMESPACE=<isolated DII namespace>`
- `IDENTITY_KMS_ACTIVE_KEY_ID=<pre-provisioned Ed25519 KMS key>`
- `IDENTITY_KMS_VERIFY_KEY_IDS=<active and retained previous key IDs>`
- `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:postgres`
- Either `IDENTITY_MFA_ENCRYPTION_KEY=<32-byte base64url key from the approved secret manager>` or `IDENTITY_MFA_ENCRYPTION_KEY_FILE=<absolute path to a regular owner-only file>`; configure exactly one. File-backed keys must not be group/world-readable or symlinks.
- `IDENTITY_EMAIL_DELIVERY_PROVIDER_MODULE=builtin:cloudflare-relay` and `IDENTITY_EMAIL_RELAY_URL=http://dii-email-egress:8080/send`. Configure the AWS workload OIDC issuer/token endpoint, Access audience, internal Access-key proxy URL (`http://dii-email-egress:8080/access/certs`) and protected P-384 workload signing-key file through the approved environment. The Resend API key exists only as the Cloudflare Worker secret `RESEND_API_KEY`; the approved sender is the non-secret Worker variable `DII_EMAIL_FROM` and must use a verified Metadusk sending domain. Never inject a Resend API key into the DII process or EC2 host.

The database owner must apply and verify every versioned migration in `apps/identity-core/migrations` before startup. DII checks migration checksums and refuses to start if migrations are missing or drifted; it never migrates a customer-owned database. Identities, password hashes, sessions, OAuth state, MFA ciphertext, recovery-code verifiers, one-time password-reset/email-verification tokens and rate-limit buckets are stored in PostgreSQL. MFA secrets are encrypted with AES-256-GCM using the externally managed 32-byte key. Raw recovery codes and reset tokens are never stored; only one-way digests/verifiers are persisted.

JWT signing uses pre-provisioned Ed25519 keys in AWS KMS. Private key material never enters DII; public keys are loaded from KMS metadata and exposed through JWKS. The signing-key namespace is explicitly separated from a customer identity tenant by `IDENTITY_KMS_TENANT_ID`. No key is created or rotated automatically.

This profile does not create infrastructure, provision keys, send provider traffic during startup, or grant database ownership to Metadusk. The database, credentials, backups, retention and migrations remain under the database owner's control. It is staging-only and does not enable production startup.


### Customer-owned database migration procedure

The migration operator runs from a controlled environment with the customer database owner's connection (never from the DII runtime):

```sh
cd apps/identity-core
DATABASE_URL="$CUSTOMER_DII_MIGRATION_URL" npm run migrate
```

The migration command is repeatable and checks migration checksums. The runtime receives a separate least-privilege customer-owned login through `IDENTITY_CUSTOMER_DATABASE_URL`; that login must not own the schema or have DDL privileges. Before starting durable staging, verify the migration ledger contains every version in `apps/identity-core/migrations`, then take and test a customer-controlled backup. Do not place database URLs in source control, shell history, CI logs or issue comments.


### Existing-host durable staging overlay

For the existing non-production DII host, use `deploy/docker-compose.durable-staging.yml` together with `deploy/docker-compose.metadusk.yml`. The overlay adds no containers, ports, volumes or paid services. It selects the durable profile, disables runtime migrations, reads the existing protected MFA key file, and retains the existing persistent local Ed25519 signer, PostgreSQL rate limiter and the Cloudflare Resend relay through the internal fixed-destination egress sidecar. The DII container has no direct Resend API key or general internet egress.

Before applying it, the database owner must:
1. Back up the existing DII database and verify the backup.
2. Create a non-superuser migration owner and a separate restricted runtime login; the runtime login must not own the database/schema and must not have DDL or `BYPASSRLS` privileges.
3. Apply and verify all checked-in migrations using the migration-owner credential.
4. Supply `IDENTITY_CUSTOMER_DATABASE_URL` in the protected `/etc/metadusk-identity/identity.env` file. Never put the URL in Git or a shell command.

Then validate and apply the overlay from the deployment directory:

```sh
docker compose -f docker-compose.metadusk.yml -f docker-compose.durable-staging.yml config
docker compose -f docker-compose.metadusk.yml -f docker-compose.durable-staging.yml up -d identity
```

Do not run the second command until the runtime URL uses the restricted role and the migration ledger is verified. The ephemeral preview remains a separate service and must not be pointed at this database.

### First-party account-security provider boundary

The first-party account-security implementation is selected through the versioned provider contract in `src/first-party-account-security-provider-contract.mjs`.

- Omit `IDENTITY_FIRST_PARTY_ACCOUNT_SECURITY_PROVIDER_MODULE` or set it to `builtin:postgres` to retain the current PostgreSQL implementation.
- A reviewed operator-owned module may be selected with `IDENTITY_FIRST_PARTY_ACCOUNT_SECURITY_PROVIDER_MODULE=/absolute/path/to/provider.mjs`. It must export `createFirstPartyAccountSecurityProvider({ pool, identityRepository, sessions, encryptionKey, emailDelivery })` (or a default factory) and implement every operation in contract version 1.0.0.
- The loader rejects relative paths, validates the complete operation contract and freezes the dependency object. The module is trusted executable deployment code; never accept its path from a tenant or API request.
- Provider contract declarations are not conformance evidence. Do not enable a custom provider in production until atomic single-use, TOTP replay, recovery-code consumption, session revocation, password-reset invalidation and token-revocation guarantees have independent tests and approval.

This provider seam does not replace the identity repository, sessions, OAuth state, signing provider or customer-owned persistence boundary. It is an incremental decoupling step, not a claim of database-free first-party authority or production readiness.


## Database-free delegated runtime

DII can run without a DII database when identity and session authority are delegated to a customer-owned provider. This is a supported operating mode, not a first-party PostgreSQL deployment with the database removed.

Configure the customer provider explicitly:

- `IDENTITY_AUTHORITY=customer`
- `IDENTITY_PERSISTENCE=memory`
- `IDENTITY_CUSTOMER_PROVIDER_MODULE=/absolute/path/to/customer-provider.mjs`
- `IDENTITY_CUSTOMER_TENANT_ID=<customer-tenant-id>`
- Leave `DATABASE_URL`, `IDENTITY_DATABASE_URL`, `IDENTITY_CUSTOMER_DATABASE_URL` and `IDENTITY_CUSTOMER_METADATA_STORE_MODULE` unset when no database is wanted.

The customer provider remains authoritative for credential verification, identity records, profile changes, session issuance, session validation and session revocation. DII delegates these operations and does not create a second local identity or session authority. If the provider is unavailable, the operation fails closed; DII does not fall back to a local identity/session store or a Metadusk database.

When no customer metadata provider is configured, application, organisation, service-identity and federation registries use the explicitly selected in-memory development adapters. Those metadata records are process-local, are not durable across restarts or replicas, and must not be treated as production-grade OAuth client registration, organisation governance or federation state. Configure a customer-owned metadata provider for those durable capabilities. The database-free profile does not claim that volatile metadata is durable.

This mode supports delegated authentication and customer-owned identity/session lifecycle without a database. It is distinct from the optional customer-PostgreSQL first-party staging profile above. A customer may choose a database-backed provider, but DII does not require or provision that database.

## Owner-approved three-mode storage requirement

DII is zero-database itself and supports three customer choices: standalone with no connected database, customer-owned database, and Metadusk MIS when released. All three must pass the same identification capability and assurance conformance suite. TradeMate explicitly selects the customer-owned database mode with its existing PostgreSQL; it does not use standalone or MIS.

The current implementation is not yet compliant with full parity:

- The `standalone` production profile uses process-local identity/session and metadata state, is single-instance/non-durable, and disables OAuth/OIDC issuance and federation.
- The first-party ephemeral preview is a staging-only memory profile and returns HTTP 501 for durable MFA.
- The first-party account-security implementation currently depends on PostgreSQL-backed state; this does not authorize DII to own a database.

These are implementation gaps, not approved capability limitations. Do not present these profiles as full-parity production options. Implement the no-database credential/authority and lifecycle/revocation design, the customer-owned adapter contract, and the MIS adapter under [the storage-mode parity and state contract](../../docs/architecture/DII-STORAGE-MODE-PARITY-AND-STATE-CONTRACT.md). Run the same synthetic conformance suite for each mode before production qualification. Do not add hidden persistence or weaken the zero-database boundary.

