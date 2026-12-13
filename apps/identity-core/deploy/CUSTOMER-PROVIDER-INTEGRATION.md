# Customer-owned provider integration contract

This document specifies the delegated customer-server authentication mode. Metadusk Identity also supports the separate customer-database authentication mode described in [Customer-database authentication integration](CUSTOMER-DATABASE-AUTHENTICATION.md). Both modes keep customer credentials, identity records, sessions, recovery state and MFA state under customer control. This document does not select, provision or activate a provider.

## 1. Required integration modules

The delegated self-hosted profile loads four trusted modules from absolute paths:

| Environment variable | Module export | Factory input | Required result |
| --- | --- | --- | --- |
| `IDENTITY_CUSTOMER_PROVIDER_MODULE` | `createCustomerIdentityProvider` | `{ tenantId, env }` | Identity/session provider, including account-security methods |
| `IDENTITY_CUSTOMER_METADATA_STORE_MODULE` | `createCustomerMetadataStore` | `{ tenantId, env }` | Durable metadata and OAuth/OIDC state store |
| `IDENTITY_SIGNING_KEY_PROVIDER_MODULE` | `createSigningKeyProvider` | `{ env }` | Customer-managed Ed25519 signing adapter |
| `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE` | `createAccountSecurityRateLimiter` | `{ env }` | Distributed rate-limiter function |

The same `tenantId` must be used by the identity and metadata modules. Each module must export the named factory (or a default factory). Factories may be asynchronous.

All four module paths are mandatory in the self-hosted staging profile. Files must be regular files at absolute paths, readable by the service account, owned by root or the trusted deployment account, and not group/world writable. Their parent directories must meet the same ownership and write restrictions. Secrets must be obtained at runtime from an approved secret manager or protected environment; never place credentials or private keys in source files.

## 2. Delegated customer identity and session provider

Contract version: `2.0.0`.

The provider must implement:

- `authenticate(credentials, context)`: authenticate against the customer's existing identity authority and return a customer-issued session result, or `null` for rejected credentials.
- `verifySession(sessionToken, context)`: verify the customer-owned session and return its subject, expiry and original authentication time, or `null`.
- `revokeSession(sessionToken, context)`: revoke that customer-owned session.
- `getIdentity(subject, context)`: return the subject's approved public identity record.
- `updateProfile(subject, patch, context)`: apply the supported profile update and return the updated public identity record.
- `healthCheck(context)`: required by the self-hosted profile; return exactly `true` only when the identity/session dependency is healthy.

### Authentication ownership and credential handling (delegated mode)

The customer remains the authentication authority in this integration. The customer's provider performs password verification and issues, verifies, and revokes the customer-owned session. Metadusk Identity does not create password hashes, retain credential records, or become the account system of record. MAS is a separate future opt-in service and is not part of this provider contract.

In the current HTTP adapter flow, a client submits credentials to `POST /v1/sessions`; the Identity HTTP layer forwards the request data to the trusted customer's `authenticate(credentials, context)` module method. The customer provider must perform the actual verification against the customer's own authentication system and return a customer-issued session. Identity does not persist the credentials or session authority. The returned customer session is then used for subsequent verification and revocation through the same customer provider.

Because this flow transiently relays credentials through the Identity process, deployments must use authenticated TLS on every network hop, restrict access to the customer provider, and ensure reverse proxies, application performance monitoring, traces, crash reports, and provider diagnostics never capture request bodies or credential values. The HTTP request logger must remain metadata-only. Provider errors exposed to clients and logs must not include submitted credentials or secrets.

This contract describes credential delegation through the Identity endpoint; it does not claim that credentials bypass the Identity process. If a customer requires credentials never to transit Identity, that is a different integration mode and must be designed and reviewed explicitly rather than assumed to be supported by this contract.

The session returned by `authenticate` must contain:

```js
{
  sessionToken: "customer-issued-opaque-session-token",
  subject: "stable-customer-subject",
  expiresAt: "2030-01-01T12:00:00Z",
  authTime: "2030-01-01T11:00:00Z"
}
```

The opaque session token must be 40–128 characters from `[A-Za-z0-9._~-]`. Expiry must be in the future; `authTime` must be a valid timestamp not in the future. Metadusk Identity validates these properties and delegates session verification and revocation back to the customer provider.

Identity records must contain `subject`, `status` (`active`, `suspended`, or `closed`), and optional `email` and `displayName`. The returned subject must match the requested subject. Email is limited to 254 characters and display name to 100 characters. Only `displayName` profile updates are accepted by the current adapter.

Registration and account lifecycle/status changes remain owned by the customer application. The adapter intentionally rejects identity registration and status mutation through Metadusk Identity.

### Account-security capabilities

The same customer identity provider may implement these optional methods. Unsupported methods return a not-configured response rather than silently using Metadusk-owned storage:

- `requestPasswordReset({ email }, context)`
- `completePasswordReset({ token, newPassword }, context)`
- `requestEmailVerification(subject, context)`
- `completeEmailVerification({ token }, context)`
- `listSessions(subject, context)`
- `revokeSession(subject, sessionId, context)`: this is an intentional overload of the required session-token revocation method above. The adapter calls the same provider method with `(sessionToken, context)` for current-session logout and `(subject, sessionId, context)` for revoking a listed session. Implementations must distinguish these call shapes unambiguously; do not treat the second argument as interchangeable.
- `beginMfaEnrollment(subject, method, context)`
- `confirmMfaEnrollment(subject, challengeId, proof, context)`
- `beginMfaDisable(subject, method, context)`
- `disableMfa(subject, method, proofOrChallenge, context)`: for TOTP, `proofOrChallenge` is the one-time code string; for WebAuthn, it is `{ challengeId, response }`, where `response` is the credential assertion.

The customer provider owns reset/verification token generation, delivery, purpose binding, expiry, single-use redemption, password policy and password-hash changes, MFA secrets/credentials, recovery codes, session revocation, and audit records. `listSessions(subject, context)` returns an array of records with `id` plus optional ISO timestamps `createdAt`, `lastSeenAt`, `expiresAt`, and optional boolean `current`; the adapter exposes at most 100 records. `beginMfaEnrollment` returns `{ challengeId, provisioningUri }` for TOTP or `{ challengeId, publicOptions }` for WebAuthn. `beginMfaDisable` returns `{ challengeId, publicOptions }` for WebAuthn. `confirmMfaEnrollment` accepts a TOTP code or WebAuthn registration credential; `disableMfa` accepts a TOTP code or WebAuthn assertion wrapped with its challenge ID. Password-reset requests must not disclose whether an account exists. Recovery and MFA challenge operations must be tenant- and subject-bound, expire, and be single-use under concurrent requests. WebAuthn verification must be performed by a trusted customer-side implementation; the adapter validates the shape of the proof but does not replace cryptographic verification.

The provider must not log passwords, tokens, MFA proofs, recovery codes, session cookies, or full credential payloads. Do not send credentials to an unrelated public endpoint. Use the customer's approved authentication service and protected transport.

## 3. Durable metadata and OAuth/OIDC state store

Contract version: `1.1.0`; OAuth state contract version: `1.2.0`.

The module must export `createCustomerMetadataStore({ tenantId, env })`. The returned object must implement every operation below and expose `healthCheck(context)`, returning exactly `true` when the durable store is healthy.

- `applications`: `create`, `list`, `find`, `authenticate`, `rotate`, `revoke`
- `organisations`: `create`, `find`, `listForIdentity`, `membership`, `members`, `addMember`, `updateRole`, `removeMember`
- `serviceIdentities`: `create`, `find`, `authenticate`, `rotate`, `revoke`
- `federation`: `create`, `list`, `find`, `findByAudience`, `revoke`
- `oauthState`: `getConsent`, `saveConsent`, `createPending`, `consumePending`, `createAuthorizationCode`, `redeemAuthorizationCode`, `recordIssuedToken`, `isTokenRevoked`, `revokeToken`, `revokeConsent`

The store is responsible for durable writes, transactionality, tenant isolation, uniqueness, expiry, and atomic single-use/revocation semantics. In particular, authorization-code redemption, pending authorization consumption, and one-time protocol state must be atomic under concurrency. `oauthState.isTokenRevoked` must return a boolean. The adapter does not fall back to process-local state.

## 4. Managed signing-key provider

Contract version: `1.0.0`.

The module must export `createSigningKeyProvider({ env })`. The provider implements:

- `getActiveKey()`: synchronously return `{ kid, publicJwk }`.
- `getPublicKeys()`: synchronously return 1–12 public-only Ed25519 JWK records, including the active key and any previous keys still needed to verify valid tokens.
- `sign({ kid, signingInput })`: sign the exact input using the managed private key and return a canonical 86-character base64url Ed25519 signature.
- `rotate()`: optional provider-managed rotation operation.
- `healthCheck()`: required by the self-hosted profile; return exactly `true` only when signing and public-key metadata are available.

Private key bytes and private JWK fields must never leave the KMS/HSM/remote signer. Public keys must use `kty=OKP`, `crv=Ed25519`, and a unique stable `kid`. The Identity adapter verifies every returned signature against the advertised public key. Retain old public keys until all tokens signed by them have expired, including clock-skew allowance. Rotation is a privileged write operation and must be tested only in an isolated non-production key namespace with explicit authorization.

## 5. Distributed account-security rate limiter

The module must export `createAccountSecurityRateLimiter({ env })`. The factory returns an asynchronous function:

```js
async function rateLimiter({ action, subject, requestContext }) {
  // return true to allow; false to deny
}
rateLimiter.healthCheck = async () => true;
```

The function must return exactly `true` to allow an operation. Any other result denies the request; an exception fails closed with HTTP 503. The limiter must be shared across all Identity instances, use bounded/expiring state, and resist key cardinality attacks. It receives action names, an opaque subject digest where available, and request context (IP address and bounded user-agent). Do not persist raw email addresses, passwords, tokens, cookies, or request bodies as rate-limit keys. Apply distinct policies to reset requests, reset completion and other account-security operations. Configure limits based on the customer's threat model and traffic; do not use an in-process-only limiter for a multi-instance deployment.

## 6. Staging qualification sequence

1. Select the customer's existing identity authority and confirm it can authenticate users, verify/revoke sessions, expose stable subjects, and own recovery/MFA.
2. Confirm the customer metadata store can provide the required transactional and atomic semantics.
3. Select a customer-approved KMS/HSM/remote signer supporting Ed25519, public-key publication, and rotation.
4. Select a distributed rate limiter already operated by the customer.
5. Implement the four adapters in a customer-controlled repository/environment. Keep secrets outside source control.
6. Create a dedicated synthetic tenant and synthetic identities in a non-production environment. Do not use real customer accounts for conformance tests.
7. Run identity-provider and metadata-store conformance suites. Run signing conformance only with explicit authorization for synthetic signing and, separately, rotation. Account-security conformance requires explicit test-write authorization and reserved synthetic fixtures.
8. Configure the four trusted module paths and run the self-hosted preflight. The preflight checks path/configuration safety; it deliberately does not execute modules or prove remote health.
9. Start the staging service and confirm readiness proves every dependency health check returned exactly `true`. Run HTTP smoke tests, tenant-isolation tests, replay/concurrency tests, key rotation/verification tests, and recovery/session-revocation tests.
10. Obtain independent security, privacy/legal, operations and customer-owner approval before any production configuration. Production startup remains release-gated; this document does not authorize production deployment or route activation.

## 7. Explicit non-goals

- No vendor is selected by this contract.
- No credentials, identity data, sessions, MFA secrets, OAuth state, or private signing keys are stored by Metadusk in delegated mode.
- No customer provider is activated by CI fixtures or this documentation.
- No other customer's infrastructure is reused; every customer supplies and controls its own providers and resources.
- No new AWS resources, paid Cloudflare plan, database, or storage service is required by this contract.
