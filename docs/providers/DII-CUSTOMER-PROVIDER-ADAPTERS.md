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

Use a dedicated role restricted to the required schema/table, enforce tenant-specific access at the database boundary, and configure TLS with certificate verification. This generic schema applies only to generic customer adapters. TradeMate uses its own reviewed `trademate_private` schema and the TradeMate-specific adapters below; do not apply this generic DDL to TradeMate.

The schema enables and forces PostgreSQL row-level security. The policy checks both transaction-local `app.tenant_id` and a protected `dii_customer_metadata_tenant_access` mapping from `current_user` to one tenant. Runtime queries set the transaction-local value, but changing that value alone cannot cross the role-to-tenant mapping. Use a separate dedicated non-superuser runtime role for each tenant, without `BYPASSRLS`; the customer database owner must insert that role-to-tenant mapping and grant the role `SELECT` on the mapping table. Do not grant the runtime role permission to modify the mapping. The metadata adapter provides tenant-keyed registries, OAuth/OIDC protocol state, atomic single-use authorization-code/pending-state consumption, refresh-token rotation and revocation. The adapter exposes `cleanupExpired()` for customer-controlled retention scheduling; it deletes only expired rows for its tenant. Schedule it under the customer's retention policy. The DII database-free operating mode remains supported when this optional adapter is not configured; capabilities requiring durable state must fail closed without an authority.

## 3. TradeMate first-customer PostgreSQL integration

TradeMate is the selected first DII customer. Its existing PostgreSQL database remains customer-owned; DII does not create, own or automatically migrate it. The matching adapter modules are:

- Authentication: `apps/identity-core/adapters/trademate-customer-database-auth.mjs`
- Metadata and OAuth/OIDC state: `apps/identity-core/src/trademate-postgres-metadata-store.mjs`
- Distributed account-security rate limiting: `apps/identity-core/src/trademate-postgres-rate-limiter.mjs`

The TradeMate repository contains customer-controlled migrations 063 (authentication functions and grants), 064 (initial atomic distributed rate-limit counters), 065 (customer-owned metadata/OAuth state) and 066 (additive rate-limit action-contract update). The database owner must review and apply them to isolated staging through TradeMate's migration process. The DII runtime must never apply them. The dedicated login is `trademate_identity_login`, which may assume the restricted `trademate_identity` capability role; do not use the broad `trademate_app` role. Confirm exact role attributes, function grants and network reachability before enabling the adapters.

Configure the DII runtime with:

- `IDENTITY_PERSISTENCE=memory`
- `IDENTITY_CUSTOMER_TENANT_ID=<TradeMate tenant>`
- `IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE=/app/adapters/trademate-customer-database-auth.mjs`
- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE=/app/src/trademate-postgres-metadata-store.mjs`
- `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=/app/src/trademate-postgres-rate-limiter.mjs`
- `TRADEMATE_IDENTITY_DATABASE_URL`, `TRADEMATE_IDENTITY_PGSSLMODE=verify-full`, `TRADEMATE_IDENTITY_PGSSLROOTCERT`, `IDENTITY_CUSTOMER_TOTP_ENCRYPTION_KEY`, and `TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY` from the customer's approved secret manager.

The included `npm run conformance:trademate-auth`, `npm run conformance:metadata` and `npm run conformance:rate-limiter` commands are restricted to staging/test and reserved synthetic fixtures. They must be run against the actual isolated TradeMate staging database before the customer integration is qualified. The PostgreSQL rate limiter is an accepted alternative to Redis/Valkey for this customer; no Redis deployment is required. Its `TRADEMATE_IDENTITY_RATE_LIMIT_HMAC_KEY` must be a dedicated random 32-byte base64url key, stored in the customer-owned `trademate/staging/dii-identity` secret and installed by the root-only staging environment installer. Generate it once in a trusted operator shell with `node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url') + '\\n')"`, then write it directly to the customer-owned secret without placing it in source control, CI logs or shell history. Do not reuse the database password, TOTP encryption key, Redis HMAC key or any signing key. The adapter HMACs the already opaque HTTP-layer subject/token digest (or IP fallback) before sending it to PostgreSQL; only the keyed digest is retained in the counter table. Missing or malformed key material fails startup. The PostgreSQL action policy and adapter must support every action invoked by the HTTP server; a parity regression test enforces this contract. This integration does not alter MTS, which remains database-free.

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

## 6. OIDC provider conformance

Run `npm run conformance:oidc-provider` only against a staging/test issuer and a reserved synthetic tenant. Set `NODE_ENV=staging` (or `test`), `IDENTITY_OIDC_CONFORMANCE_APPROVED=true`, `IDENTITY_OIDC_ALLOW_LOOPBACK_REDIRECT=true`, `IDENTITY_CUSTOMER_TENANT_ID=mdi-conformance-<unique>`, `IDENTITY_OIDC_CONFORMANCE_EXPECTED_SUBJECT=<synthetic-subject>`, and `IDENTITY_OIDC_REDIRECT_URI=http://127.0.0.1:<port>/callback`. The normal HTTPS requirement remains in force outside this explicitly approved loopback conformance mode.

The runner opens a local callback listener, prints the authorization URL, and waits for an operator to authenticate with the synthetic test account. It then checks authorization-code + PKCE, one-time state, nonce and ID-token signature, userinfo subject matching, durable session verification, and revocation. It revokes the test session and deletes the synthetic identity snapshot. Do not use a real user's account. The customer-owned metadata database must already have the supplied schema applied.

## 7. Runtime mode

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


## 7. First-party durable DII staging profile

For Metadusk's own DII authority, use the separate opt-in `IDENTITY_STAGING_DURABLE=true` profile documented in `apps/identity-core/README.md`. It requires customer-owned PostgreSQL, externally applied/checksummed migrations, a managed Ed25519 KMS key, a distributed PostgreSQL account-security limiter, a 32-byte externally managed MFA encryption key and an email-delivery provider. It does not use the delegated customer authentication modules above and does not enable production startup. For the Cloudflare relay, configure its fixed relay URL and the AWS workload OIDC signing-key file/audience/token endpoint; those dependencies are mandatory and readiness-checked.
