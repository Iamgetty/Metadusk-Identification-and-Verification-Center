# DII delegated customer onboarding

This runbook applies only to a customer-operated delegated DII installation. It does not configure or replace Metadusk's first-party DII identity authority, and it does not make a customer installation active.

## Current provisioning state

The AWS Secrets Manager entry `metadusk/dii/production/provider-config` in `eu-north-1` is reserved for onboarding and currently contains an empty JSON object. It has no customer credentials. The installer must fail closed while the secret is empty or incomplete.

Do not populate the secret with examples, guessed values, development credentials, or placeholders. Do not install the runtime reader IAM policy or run the installer until a real customer has supplied the required integration details and the complete configuration has been reviewed and approved.

## Customer information required

Collect these values from the customer and the owners of the corresponding services, using an approved secure exchange. Never put secret values in tickets, pull requests, source control, chat, or this document.

### Customer OIDC identity provider

- Customer OIDC issuer URL (HTTPS).
- OIDC client ID and client secret issued for DII.
- Exact customer-approved token audience value(s).
- Customer tenant identifier (1–128 characters; letters, digits, dot, underscore, colon and hyphen only).
- Customer-approved OIDC scopes, including `openid`.
- Exact customer OIDC redirect registration must match the DII callback below.
- A newly generated 32-byte OIDC session encryption key, encoded as canonical unpadded base64url.

### Metadata provider

Choose and provision one supported metadata adapter:

- HTTP metadata service: customer-owned HTTPS origin and a service token of at least 32 characters; or
- PostgreSQL metadata store: customer-owned PostgreSQL URL with database name and protected credentials.

The metadata adapter setting must be either `/app/adapters/http-customer-metadata-store.mjs` or `builtin:postgres`. The corresponding optional variables are `IDENTITY_CUSTOMER_METADATA_API_URL` and `IDENTITY_CUSTOMER_METADATA_API_TOKEN`, or `IDENTITY_CUSTOMER_METADATA_DATABASE_URL`.

### Account-security rate limiter

Choose and provision one supported limiter:

- HTTP distributed limiter: customer-owned HTTPS endpoint and token of at least 32 characters;
- Redis: use TLS for remote Redis, and supply the matching tenant ID plus a generated 32-byte HMAC key encoded as canonical unpadded base64url; or
- PostgreSQL: customer-owned PostgreSQL URL, matching tenant ID, and a generated 32-byte HMAC key encoded as canonical unpadded base64url.

The limiter adapter setting must be one of `/app/adapters/http-distributed-rate-limiter.mjs`, `builtin:redis`, or `builtin:postgres`. Supply only the optional variables required by the selected adapter.

### Signing integration

- The approved remote signer origin is the dedicated DII signer Worker.
- Supply the signer shared secret through the secure onboarding process; it must be at least 32 characters.
- Supply the signer's active key ID and complete Ed25519 public JWK set as JSON. The active key must be present; the installer accepts 1–12 valid Ed25519 public keys.
- Confirm key ownership, rotation procedure, and the exact public-key set with the signer owner. Never request or store a private signing key in this configuration.

## Installer-enforced profile

The installer is authoritative. It accepts exactly the following required JSON string keys:

```text
NODE_ENV
PORT
HOST
IDENTITY_SELF_HOSTED_NETWORK_MODE
IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK
IDENTITY_AUTHORITY
IDENTITY_ISSUER
IDENTITY_TOKEN_AUDIENCES
IDENTITY_PERSISTENCE
IDENTITY_AUTO_MIGRATE
IDENTITY_CUSTOMER_TENANT_ID
IDENTITY_CUSTOMER_PROVIDER_MODULE
IDENTITY_CUSTOMER_METADATA_STORE_MODULE
IDENTITY_SIGNING_KEY_PROVIDER_MODULE
IDENTITY_SIGNER_URL
IDENTITY_SIGNER_SHARED_SECRET
IDENTITY_SIGNING_PUBLIC_KEYS_JSON
IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE
IDENTITY_OIDC_ISSUER
IDENTITY_OIDC_CLIENT_ID
IDENTITY_OIDC_CLIENT_SECRET
IDENTITY_OIDC_REDIRECT_URI
IDENTITY_OIDC_SESSION_ENCRYPTION_KEY
IDENTITY_OIDC_SCOPES
```

The only accepted optional keys are:

```text
IDENTITY_CUSTOMER_METADATA_API_URL
IDENTITY_CUSTOMER_METADATA_API_TOKEN
IDENTITY_CUSTOMER_METADATA_DATABASE_URL
IDENTITY_DISTRIBUTED_RATE_LIMITER_URL
IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN
IDENTITY_RATE_LIMIT_POSTGRES_URL
IDENTITY_RATE_LIMIT_TENANT_ID
IDENTITY_RATE_LIMIT_HMAC_KEY
IDENTITY_RATE_LIMIT_REDIS_URL
```

The installer enforces these fixed profile values and endpoints; do not ask a customer to override them:

- `NODE_ENV=production`
- `IDENTITY_AUTHORITY=customer`
- `IDENTITY_PERSISTENCE=memory` and `IDENTITY_AUTO_MIGRATE=false` (delegated DII remains database-free; optional customer databases above are only for customer metadata or rate limiting)
- `PORT=8788`, `HOST=0.0.0.0`, network mode `container`, health check required
- Customer provider module `builtin:oidc`
- Signing provider `builtin:cloudflare-remote`
- DII issuer: `https://metadusk-dii-edge.metadusk.workers.dev`
- OIDC callback: `https://metadusk-dii-edge.metadusk.workers.dev/auth/oidc/callback`
- Remote signer origin: `https://metadusk-dii-signer.metadusk.workers.dev`

All required values must be non-empty strings. Newlines, carriage returns, NUL bytes, placeholders, unsupported keys, malformed URLs, invalid key material, and tenant mismatches are rejected. The full validation logic in `apps/identity-core/deploy/scripts/install-production-provider-config.py` takes precedence over this summary.

## Secure onboarding sequence

1. Identify the customer and record the approved tenant identifier and named technical owners.
2. Confirm the customer's OIDC issuer, client registration, audience, callback, scopes, metadata adapter, rate limiter, and signer integration.
3. Generate customer-specific secrets and keys using approved secret-generation procedures. Exchange them only through the approved secure channel.
4. Build the JSON object with exactly the required keys and only the optional keys needed for the selected adapters. Keep all values as JSON strings.
5. Review the complete configuration against the installer and have the customer/provider owners verify their values. Do not echo secrets in logs or review comments.
6. Obtain explicit operational approval before writing the populated JSON to Secrets Manager or changing IAM permissions.
7. Install the least-privilege secret reader permission only after approval, then run the installer under its documented root-only controls. It writes `/etc/metadusk-dii/identity.env` with root ownership and mode `0600`.
8. Run the delegated provider qualification against the selected immutable image. Investigate any failure without weakening validation or exposing secret values.
9. Keep the generated runtime profile in qualification-only state until the separate production release approval and deployment authorization are granted.

## Safety boundaries

- This process does not activate a customer, deploy a container, change traffic, or approve a production release.
- Do not install the provider reader IAM policy while the secret is empty or before explicit approval.
- Do not place customer credentials or private keys in GitHub.
- Do not change first-party DII, MAS, MTS, or TradeMate configuration as part of delegated customer onboarding.
- An empty reserved secret means onboarding has not started; it is not evidence of a configured or qualified customer.
