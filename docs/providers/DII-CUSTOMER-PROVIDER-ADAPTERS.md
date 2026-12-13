# DII customer provider adapters

These adapters are optional DII integrations. They do not create infrastructure, provision secrets, run customer migrations, or activate themselves. MTS does not use any of these adapters and remains stateless and database-free.

## 1. Customer OIDC identity provider

Set:

- `IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc`
- `IDENTITY_CUSTOMER_TENANT_ID=<customer tenant>`
- `IDENTITY_OIDC_ISSUER=https://<issuer>`
- `IDENTITY_OIDC_CLIENT_ID=<client id>`
- `IDENTITY_OIDC_CLIENT_SECRET=<client secret>`
- `IDENTITY_OIDC_REDIRECT_URI=https://<DII host>/v1/oidc/callback`
- `IDENTITY_OIDC_SESSION_ENCRYPTION_KEY=<32-byte base64url key>`

The issuer must publish OIDC discovery metadata with HTTPS authorization, token, JWKS and userinfo endpoints; authorization-code response support; and PKCE S256. ID tokens must use RS256. The adapter validates the issuer, audience, expiry, issued-at, nonce and signature, refreshes JWKS on unknown key IDs, and calls userinfo when validating sessions. If introspection is published, it is also required to report an active session and matching subject.

The login sequence is:

1. Client calls `POST /v1/oidc/authorize` with optional `scope`.
2. Client navigates the browser to the returned `authorizationUrl`.
3. The identity provider redirects to `GET /v1/oidc/callback`.
4. DII atomically consumes the stored state, checks PKCE and nonce, exchanges the code, verifies the ID token, and stores the provider access token encrypted in the customer's metadata store.
5. DII issues its own opaque HttpOnly session cookie. Logout revokes the upstream token when a revocation endpoint is published and always deletes the local customer-owned session.

Password login at `POST /v1/sessions` is disabled in this mode. OIDC login requires durable state/session authority; it is not silently kept in process memory.

## 2. Customer-owned PostgreSQL metadata

Set:

- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:postgres`
- `IDENTITY_CUSTOMER_METADATA_DATABASE_URL=<customer-owned PostgreSQL URL>`

The database must be owned and administered by the customer. Apply `apps/identity-core/sql/customer-metadata-store.sql` manually as the customer database owner before enabling the adapter. The runtime never runs this DDL or applies migrations. After creating a dedicated non-superuser login role, the customer database owner binds it to exactly one tenant and grants it the required privileges, for example:

```sql
INSERT INTO dii_customer_metadata_tenant_access (db_role, tenant_id)
VALUES ('dii_runtime_tenant_a', 'tenant-a');
GRANT SELECT ON dii_customer_metadata_tenant_access TO dii_runtime_tenant_a;
GRANT SELECT, INSERT, UPDATE, DELETE ON dii_customer_metadata TO dii_runtime_tenant_a;
```

Use a dedicated role restricted to the required schema/table, enforce tenant-specific access at the database boundary, and configure TLS with certificate verification. When a customer-managed TCP proxy hostname differs from the database certificate hostname, set `IDENTITY_POSTGRES_SSL_SERVERNAME` to the certificate hostname; DII keeps certificate verification enabled and validates against that explicit name. `IDENTITY_POSTGRES_SSL_CA` or `IDENTITY_POSTGRES_SSL_CA_FILE` can supply a customer trust bundle. This generic schema applies only to generic customer adapters. The generic schema and provider contracts are customer-neutral; each customer applies its own reviewed schema and grants.

The schema enables and forces PostgreSQL row-level security. The policy checks both transaction-local `app.tenant_id` and a protected `dii_customer_metadata_tenant_access` mapping from `current_user` to one tenant. Runtime queries set the transaction-local value, but changing that value alone cannot cross the role-to-tenant mapping. Use a separate dedicated non-superuser runtime role for each tenant, without `BYPASSRLS`; the customer database owner must insert that role-to-tenant mapping and grant the role `SELECT` on the mapping table. Do not grant the runtime role permission to modify the mapping. The metadata adapter provides tenant-keyed registries, OAuth/OIDC protocol state, atomic single-use authorization-code/pending-state consumption, refresh-token rotation and revocation. The adapter exposes `cleanupExpired()` for customer-controlled retention scheduling; it deletes only expired rows for its tenant. Schedule it under the customer's retention policy. The DII database-free operating mode remains supported when this optional adapter is not configured; capabilities requiring durable state must fail closed without an authority.

## 3. Customer-owned database authentication

For customers who choose to keep credentials and sessions in their own database, implement the versioned `CUSTOMER_DATABASE_AUTH_CONTRACT_VERSION` provider contract and configure:

- `IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE=<absolute path to reviewed provider module>`
- `IDENTITY_CUSTOMER_TENANT_ID=<customer tenant>`

The module exports `createCustomerDatabaseAuthenticationProvider({ tenantId, env })` and returns the required credential lookup, session create/verify/revoke, MFA challenge/complete, identity lookup, `sessionTtlSeconds`, `contractVersion: 1.0.0`, and `healthCheck()` methods. DII verifies passwords and enforces the shared authentication/session policy; the customer provider owns credential records, MFA state and durable sessions. The provider must enforce tenant isolation and use a least-privilege customer-owned database role. DII never creates customer schema, runs migrations, or assumes a particular database schema.

This is an optional customer integration capability, not part of the delegated-OIDC DII launch profile. The launch profile continues to require the customer OIDC provider, durable customer metadata provider, managed signing and distributed rate limiting. A customer database-auth provider cannot be combined with the OIDC identity provider or Metadusk's identity repository.

Qualify only against staging/test with a reserved synthetic tenant and `.invalid` email. Set `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_APPROVED=true`, `IDENTITY_ALLOW_CONFORMANCE_WRITES=true`, `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_EMAIL`, `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_SUBJECT`, and inject `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_PASSWORD` (and the six-digit `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_TOTP_CODE` when the synthetic account has MFA) through a protected operator environment. Run `npm run conformance:customer-database-auth`. The runner refuses production, requires explicit synthetic-write authorization, verifies password and MFA policy, session creation, verification and revocation, and redacts provider failures. Never use real customer credentials.

## 4. AWS KMS Ed25519 signing

Set:

- `IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:aws-kms`
- `AWS_REGION=<customer AWS region>`
- `IDENTITY_KMS_TENANT_ID=<customer tenant or first-party DII key namespace owner>` (for customer-hosted first-party DII, this avoids requiring a delegated customer identity tenant)
- `IDENTITY_KMS_KEY_NAMESPACE=<dedicated key namespace>`
- `IDENTITY_KMS_ACTIVE_KEY_ID=<pre-provisioned key id>`
- `IDENTITY_KMS_VERIFY_KEY_IDS=<active key id>[,<previous key id>...]`
- Optional: `IDENTITY_KMS_NEXT_KEY_ID=<pre-provisioned next key id>`

Every key must be enabled, use `ECC_NIST_EDWARDS25519` with `SIGN_VERIFY`, and carry exact tags:

- `metadusk:tenant-id=<customer tenant>`
- `metadusk:key-namespace=<dedicated key namespace>`
- `metadusk:purpose=identity-signing`

The adapter uses native AWS SigV4 with the AWS workload credential chain (temporary environment credentials, ECS task credentials, or EC2 instance-role credentials); prefer workload roles and do not configure long-lived access keys. It signs the exact JWT signing input using `ED25519_SHA_512` and `MessageType=RAW`; the DII managed-signing wrapper independently verifies every returned signature locally. The private key never leaves KMS.

Keys are pre-provisioned by the customer. The adapter does not create, schedule deletion, disable or mutate KMS keys. A rotation run can switch to a pre-provisioned next key already included in the verification set; update the active/verify key configuration and roll the service to make the new selection durable. Retain previous public keys only for the intended token lifetime. Emergency key removal requires removing it from the verification set and restarting all DII instances. IAM should grant only the exact key-scoped DescribeKey, GetPublicKey, ListResourceTags and Sign actions; no CreateKey or ScheduleKeyDeletion permission is needed by the runtime.

## 5. Redis / Valkey distributed rate limiter (optional alternative)

Set:

- `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:redis`
- `IDENTITY_RATE_LIMIT_REDIS_URL=rediss://<customer Redis endpoint>`
- `IDENTITY_RATE_LIMIT_HMAC_KEY=<32-byte base64url key>`
- `IDENTITY_RATE_LIMIT_TENANT_ID=<customer tenant>`

Use TLS, private network access, and a dedicated ACL user limited to the required key prefix and scripting/counter operations. The built-in client speaks Redis RESP over a fresh TLS-validated connection per operation; it uses a single Lua script to atomically increment subject and IP buckets across instances. Subject/IP identifiers are HMACed before being used as Redis keys. Unknown actions and Redis outages fail closed. Configure Redis persistence/replication and failover according to the customer's own durability requirements; the adapter itself does not configure them.

The PostgreSQL metadata schema is provided at `apps/identity-core/sql/customer-metadata-store.sql` for customer-controlled application. Runtime startup never runs this schema. Use a customer-owned staging database and a synthetic tenant when qualifying the adapter.

## 6. PostgreSQL distributed rate limiter (optional alternative)

Set:

- `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:postgres`
- `IDENTITY_RATE_LIMIT_POSTGRES_URL=<customer-owned PostgreSQL URL>` (omit only when a trusted pool is injected by the hosting runtime)
- `IDENTITY_RATE_LIMIT_TENANT_ID=<customer tenant>`
- `IDENTITY_RATE_LIMIT_HMAC_KEY=<32-byte base64url key>`

Apply `apps/identity-core/sql/customer-postgres-rate-limiter.sql` manually as the customer database owner. Grant the runtime role only the required table access; do not grant schema ownership or migration privileges. DII never creates this table or applies migrations. The adapter uses atomic transactional counter updates, HMACs tenant/action/scope/subject identifiers before storage, requires the rate-limit tenant to match the configured customer tenant, and fails closed on storage errors. Remote database connections retain TLS certificate and hostname verification; use `IDENTITY_POSTGRES_SSL_CA` or `IDENTITY_POSTGRES_SSL_CA_FILE` for the customer CA and `IDENTITY_POSTGRES_SSL_SERVERNAME` when a TCP proxy hostname differs from the certificate hostname. Schedule `limiter.cleanupExpired()` under the customer's retention policy. The customer owns backups, availability, credentials, grants and cleanup scheduling.

Use either Redis/Valkey or PostgreSQL for distributed counters; do not configure both unless an explicit design requires separate controls. The PostgreSQL limiter is optional and does not change DII's database-free core or make a database a launch dependency.

## 7. OIDC provider conformance

Run `npm run conformance:oidc-provider` only against a staging/test issuer and a reserved synthetic tenant. Set `NODE_ENV=staging` (or `test`), `IDENTITY_OIDC_CONFORMANCE_APPROVED=true`, `IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT=true`, `IDENTITY_CUSTOMER_TENANT_ID=mdi-conformance-<unique>`, `IDENTITY_OIDC_CONFORMANCE_EXPECTED_SUBJECT=<synthetic-subject>`, and `IDENTITY_OIDC_REDIRECT_URI=http://127.0.0.1:<port>/callback`. The normal HTTPS requirement remains in force outside this explicitly approved loopback conformance mode.

The runner opens a local callback listener, prints the authorization URL, and waits for an operator to authenticate with the synthetic test account. It then checks authorization-code + PKCE, one-time state, nonce and ID-token signature, userinfo subject matching, durable session verification, and revocation. It revokes the test session and deletes the synthetic identity snapshot. Do not use a real user's account. The customer-owned metadata database must already have the supplied schema applied.

## 8. Runtime mode

The generic built-in provider module values above are opt-in. For a delegated-OIDC customer, use the generic provider contracts above. Example environment configuration:

```dotenv
IDENTITY_PERSISTENCE=memory
IDENTITY_CUSTOMER_PROVIDER_MODULE=builtin:oidc
IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:postgres
IDENTITY_CUSTOMER_TENANT_ID=<customer-tenant>
IDENTITY_SIGNING_KEY_PROVIDER_MODULE=builtin:aws-kms
IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:redis
IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true
```

The PostgreSQL URL, OIDC client secret, encryption key, KMS identifiers, Redis URL and HMAC key must be supplied through the customer's secret manager at deployment time. Never commit real values. Provider conformance must be run against isolated synthetic staging resources before the providers are qualified. Unit tests and a green CI run do not constitute real-provider qualification.


## 9. First-party email delivery

Email delivery is optional and is not a dependency of the delegated-OIDC DII launch profile. The current first-party integration uses `builtin:cloudflare-relay` only. DII sends to the fixed Cloudflare relay endpoint; the Resend API key is held exclusively as the Cloudflare Worker secret `RESEND_API_KEY`. Do not configure a Resend API key in the DII process or host, and do not select `builtin:resend` or `builtin:aws-ses`: those direct provider modules are not part of the current runtime.

The Worker requires an explicit `DII_EMAIL_FROM` sender in the `Metadusk Identity <address@verified-domain>` format. The domain must be verified with Resend before live delivery. DII's signed relay assertion binds the SHA-256 digest of the exact serialized request body; the Worker verifies it before forwarding. This protects recipient and message content from modification. The Worker also applies Resend idempotency for safe retries.

Source configuration and CI validation do not prove the live Worker version, bindings, sender-domain verification, or end-to-end delivery. Verify those through authorized read-only release evidence; deploy only through a separately approved release.

## 10. First-party durable DII staging profile

For Metadusk's own DII authority, use the separate opt-in `IDENTITY_STAGING_DURABLE=true` profile documented in `apps/identity-core/README.md`. It requires customer-owned PostgreSQL, externally applied/checksummed migrations, a managed Ed25519 KMS key, a distributed PostgreSQL account-security limiter, a 32-byte externally managed MFA encryption key and an email-delivery provider. It does not use the delegated customer authentication modules above and does not enable production startup. For the Cloudflare relay, configure its fixed relay URL and the AWS workload OIDC signing-key file/audience/token endpoint; those dependencies are mandatory and readiness-checked.
