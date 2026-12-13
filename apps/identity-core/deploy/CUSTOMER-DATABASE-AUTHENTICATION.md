# Customer-database authentication integration

**Status:** Optional, provider-neutral Identity Core capability. It is not a dependency of the delegated-OIDC DII launch profile.

This mode lets DII perform the shared authentication flow while a customer remains the owner and system of record for its credential, MFA and session data. It does not create a Metadusk credential database, move customer rows, run customer migrations, or grant DII ownership of customer accounts.

## 1. Supported customer authentication modes

| Mode | Password verification | Credential/session authority | DII's role |
| --- | --- | --- | --- |
| Delegated customer identity provider | Customer's application or identity provider | Customer systems | Delegates login, session verification and revocation |
| Customer-database authentication | DII, using the customer's approved credential verifier | Customer-owned database/provider | Verifies the submitted password and uses customer-owned operations for MFA and durable sessions |

Exactly one mode may be configured. Do not configure both. The delegated-OIDC production launch profile requires the customer OIDC provider and does not select database authentication. The database-authentication adapter remains an optional customer integration capability for separately qualified profiles and later customer onboarding.

DII itself remains database-free in this mode: set `IDENTITY_PERSISTENCE=memory`. Any database connection is created and controlled by the customer's trusted adapter. The absence of this optional adapter must not break database-free operation.

## 2. Versioned provider contract

Contract version: `1.0.0`.

Configure `IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE` to an absolute path to a reviewed, trusted ES module exporting `createCustomerDatabaseAuthenticationProvider({ tenantId, env })` (or a default factory).

The returned provider must declare:

- `contractVersion: "1.0.0"`
- `sessionTtlSeconds`: integer from 300 to 2,592,000 seconds (5 minutes to 30 days)
- `findCredentialByEmail(email, context)`
- `createSession(input, context)`
- `createMfaLoginChallenge(input, context)`
- `completeMfaLogin(input, context)`
- `verifySession(tokenHash, context)`
- `revokeSession(tokenHash, context)`
- `getIdentity(subject, context)`
- `healthCheck(context)`, returning exactly `true` only when the customer database and required authentication operations are healthy

The provider must enforce tenant isolation in its own storage boundary. Every operation receives an immutable `{ tenantId }` context. The adapter must fail closed when its database or required authority is unavailable.

### Credential lookup

`findCredentialByEmail` returns either `null` or a private record containing:

```js
{
  subject: "stable-customer-user-id",
  email: "person@example.com",
  displayName: "Customer User",
  status: "active", // active | suspended | closed
  emailVerified: true,
  mfaEnabled: false,
  passwordHash: "customer-owned-scrypt-hash"
}
```

Both `emailVerified` and `mfaEnabled` are required boolean policy fields and must come from the customer's authoritative account/MFA state. The initial verifier supports the Identity scrypt formats declared in `src/customer-database-authentication.mjs`; unsupported schemes fail closed. Do not silently reinterpret another hash algorithm or weaken the customer's password policy.

Password hashes are used only in memory for verification and compare-and-swap session issuance. They must never be included in public identity claims, API responses, logs, traces, error messages, metric labels or telemetry.

### Session storage contract

DII generates a cryptographically random 32-byte opaque session token and computes its SHA-256 hex digest. Only the digest is sent to customer storage.

`createSession(input, context)` receives:

```js
{
  subject,
  expectedPasswordHash,
  tokenHash,      // SHA-256 hex digest, never the raw session token
  expiresAt,      // ISO-8601 timestamp
  authTime,       // ISO-8601 timestamp
  request: { ipAddress, userAgent }
}
```

The provider must atomically re-check that the account is active, email-verification requirements are satisfied, and the current password hash still equals `expectedPasswordHash` before inserting the session. Return `{ authTime, expiresAt }` using timestamps read back from the committed customer session; return `false` when the compare-and-swap or account checks fail.

- `verifySession(tokenHash, context)` returns `{ subject, authTime, expiresAt }` for a valid, unexpired customer-owned session, otherwise `null`.
- `revokeSession(tokenHash, context)` revokes the current session and returns a boolean.
- The customer database remains the durable source of truth for session state and revocation. DII keeps no local copy of customer credentials or sessions.
- The provider must enforce tenant scoping, active-account checks and atomicity in its own database operations.

### TOTP login challenge protocol

When `mfaEnabled` is true, DII returns a short-lived first-factor challenge and does not issue a session or cookie until the customer provider confirms the second factor.

`createMfaLoginChallenge({ subject, expectedPasswordHash, challengeTokenHash, request }, context)` must:

- Atomically re-check the active account, verified email, unchanged password hash and enabled TOTP state.
- Store only the SHA-256 challenge digest.
- Enforce a challenge lifetime of no more than five minutes.
- Return `{ expiresAt }`, or `false` if any account or credential precondition changed.

`completeMfaLogin({ challengeTokenHash, code, sessionTokenHash, requestedExpiresAt, request }, context)` must:

- Resolve and lock a valid, unconsumed, unexpired challenge and its customer-owned MFA record.
- Verify the submitted six-digit TOTP code using the customer's own encrypted authenticator secret and key custody, or call a customer-controlled verification component.
- Enforce attempt limits, distributed/IP/account rate limits and monotonic TOTP counter replay prevention.
- In one transaction, consume the challenge, advance the last-used TOTP counter and create the customer-owned session.
- Store only the SHA-256 session-token digest and return committed `{ subject, authTime, expiresAt }` values.

The raw TOTP code, decrypted secret and encryption key must never be logged or returned to DII clients. If the customer's security policy does not permit its MFA key to enter the DII runtime, the adapter must call a customer-controlled verifier that keeps the key and plaintext secret inside the customer's boundary. If neither safe path is available, reject login rather than falling back to password-only authentication.

The public API is:

- `POST /v1/sessions`: returns HTTP 202 with `requiresTwoFactor`, `challengeToken` and `expiresAt` when MFA is enabled; it does not set a session cookie.
- `POST /v1/sessions/mfa/verify`: accepts `challengeToken` and `code`; only after successful customer-side verification does it return HTTP 201, set the session cookie and return the identity.

### Account lifecycle and additional capabilities

Registration, profile mutation, account suspension/closure, password reset, email verification, MFA enrollment, recovery codes and account deletion remain customer-owned unless a separately reviewed provider contract explicitly delegates those operations. If a capability is not implemented, DII must report it as not configured; it must not fall back to Metadusk-owned storage.

For session-list revocation, expose a separately named operation such as `revokeSessionById(subject, sessionId, context)`. Do not confuse a session identifier with a bearer token or token digest.

## 3. Database access and security requirements

- Use a dedicated customer-owned database principal for DII; do not reuse the application's broad runtime role or a database superuser.
- Grant only the minimum operations required by the adapter. Prefer narrowly scoped stored procedures/functions or views over broad table access.
- Never grant direct reads of credential tables to an ordinary application role merely to make integration easier.
- Credential lookup should return one matching account and only the fields needed for verification and public identity mapping.
- Session creation must be a transactionally guarded compare-and-swap against the exact password hash DII verified.
- Session verification and revocation must be tenant-bound, indexed and fail closed.
- For PostgreSQL, require TLS certificate and hostname verification. Use `IDENTITY_POSTGRES_SSL_CA` or `IDENTITY_POSTGRES_SSL_CA_FILE` for a customer CA bundle. If a private TCP proxy hostname differs from the certificate hostname, set `IDENTITY_POSTGRES_SSL_SERVERNAME` to the certificate hostname. Never disable TLS verification for a remote database.
- Inject connection credentials and encryption keys through the customer's protected secret manager. Never commit populated environment files or secrets.
- Customer database migrations, schema changes, backups, retention, disaster recovery and access policies remain customer-controlled. DII must not run customer migrations.

## 4. Generic staging conformance

The generic runner is `npm run conformance:customer-database-auth`. It is restricted to `NODE_ENV=staging` or `test` and requires both:

- `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_APPROVED=true`
- `IDENTITY_ALLOW_CONFORMANCE_WRITES=true`

Use a reserved synthetic tenant matching `dii-conformance-*`, a synthetic subject, an email ending in `.invalid`, and a protected test password. Configure:

- `IDENTITY_CUSTOMER_TENANT_ID`
- `IDENTITY_CUSTOMER_DATABASE_AUTH_MODULE`
- `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_EMAIL`
- `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_SUBJECT`
- `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_PASSWORD`
- `IDENTITY_CUSTOMER_AUTH_CONFORMANCE_TOTP_CODE` only when the synthetic account has MFA enabled

The runner checks provider health, synthetic account lookup and subject binding, active/verified policy, password verification, authoritative identity resolution, unknown-session rejection, session issuance, persisted verification and revocation. It also exercises the customer-owned MFA path when enabled. It revokes any issued synthetic session during cleanup and emits a redacted report. It refuses production before loading the provider.

Never use real customer credentials, production accounts or production databases for conformance. A green unit/CI run is not evidence that a real customer provider has been qualified.

## 5. Launch and customer-onboarding boundary

The database-authentication provider is an optional generic capability. It is not a special first-customer implementation, and it is not required for DII launch. Each customer must use the same versioned provider contract, trusted-module review, tenant-isolation checks and conformance gates.

TradeMate is deferred until after launch. Its future integration must follow this document and the same standard onboarding process as every other customer. Do not add customer-specific runtime branches, default tenant values, special database assumptions or launch dependencies.
