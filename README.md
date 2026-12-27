# Repository structure

The seven MIVC services are peers directly under `services/`. The implementation runtimes, SDK, CLI, documentation and GitHub automation remain in their existing locations until their dependencies are migrated safely.

```text
metadusk-identity/
├── README.md
├── architecture/                 # MIVC-wide architecture and service boundaries
├── governance/                   # MIVC consolidation and capability governance
├── docs/                         # DII/product architecture, launch, operations and evidence
│   ├── architecture/
│   ├── launch/
│   ├── operations/
│   ├── security/
│   └── ...
├── apps/
│   └── identity-core/            # DII runtime, adapters, Workers, deployment and tests
│       ├── src/
│       ├── adapters/
│       ├── cloudflare/
│       ├── contracts/
│       ├── deploy/
│       └── test/
├── packages/                     # DII/MTS SDKs and shared tooling
├── infra/                        # Infrastructure source and deployment assets
└── services/                     # Seven MIVC service workspaces
    ├── digital-identity-infrastructure/
    ├── metadusk-trust-services/
    ├── identity-governance-and-administration/
    ├── identity-intelligence-services/
    ├── digital-credential-services/
    ├── privacy-and-consent-services/
    └── digital-signature-and-trust-transactions/
```

- [Architecture](architecture/mivc-architecture-and-service-boundaries.md)
- [Governance](governance/service-capability-register.md)
- [All seven services](services/)
- [Documentation index](docs/README.md)
- [Canonical DII first-party launch path](docs/launch/DII-CANONICAL-LAUNCH-PATH.md)

---

# Metadusk Identity & Verification Center (MIVC)

**This repository is the intended canonical MIVC destination.** The existing Metadusk Identity implementation remains the protected foundation. The former standalone MIVC repository is still the source of record for its original coordination material and must remain intact until every source file, branch, pull request, requirement and relevant history has been reconciled and verified here. The consolidation and repository rename are not yet complete.

MIVC is the parent platform and engineering domain for Metadusk's identity, verification, credential, digital-signature, trust-transaction, identity-governance, privacy and identity-intelligence capabilities. It owns the cross-service architecture, governance, contracts, service boundaries and release alignment for all seven service domains.

**Metadusk Identity (DII) is one service domain within MIVC, not the name of this parent repository.** Metadusk Trust Services (MTS) is another implemented service domain. The other five service workspaces are present structurally; their presence does not mean their implementations are complete or production-ready.

## Core architecture

Metadusk Identity is the Digital Identity Infrastructure (DII) service within MIVC. Identity authority and customer storage are separate dimensions. DII itself is **zero-database** and does not own, provision, bundle or require a DII-owned database.

### Identity authority

1. **Delegated identity** — DII integrates with a customer's existing identity authority. The customer remains responsible for its users and account lifecycle. TradeMate is the first customer.
2. **First-party identity** — DII is the identity authority for Metadusk and owns identity records/lifecycle, proofing decisions, organisation relationships and authorization. MAS is the independent authentication service and owns credentials, authenticators, MFA/recovery, authentication sessions, token issuance/validation and JWKS. DII consumes MAS-authenticated principals through a versioned, authenticated integration; no external identity provider is required.

### Customer storage choices

1. **DII standalone — no database connected:** no customer database and no MIS. This is a first-class full-identification choice, not a reduced capability tier.
2. **DII + customer-owned database:** the customer connects and controls its own database through supported DII adapters and versioned contracts. TradeMate explicitly selects this choice with its existing TradeMate-owned PostgreSQL database.
3. **DII + Metadusk MIS:** optional storage through the separate Metadusk Information Storage facility. MIS is under development and is not a production option or a launch dependency for Choices 1 or 2.

The three customer storage choices remain standalone, customer-owned database, and optional MIS. The first-party standalone profile has a separate, explicitly selected durable DII State Authority requirement under the owner-approved 2026-12-27 ADR; this is not a fourth customer storage choice and is not a universal dependency for delegated or customer-selected profiles. The State Authority is not an implicit fallback: first-party standalone must select it explicitly and fail closed when it is unavailable. The State Authority implementation and first-party runtime are still being integrated and qualified; neither the legacy PostgreSQL first-party profile nor the process-memory standalone preview is the approved first-party production path. See [the canonical DII launch path](docs/launch/DII-CANONICAL-LAUNCH-PATH.md). Storage selection changes state custody, durability, retention, backup and recovery responsibilities—not identification quality or core capability. CI, synthetic fixtures and configuration flags do not prove production readiness.

TradeMate uses Choice 2. TradeMate retains ownership of its database and customer account lifecycle; DII must not create shadow Metadusk accounts or take over TradeMate password, MFA, recovery or deletion authority. Customer migrations remain customer-applied; DII verifies schema compatibility read-only and never runs customer migrations automatically.

MTS remains a separate service with its own data-ownership and operational boundary. Do not change MTS architecture or infrastructure as part of DII work without separate authorization.

See [DII identity authority, storage and launch contract](docs/architecture/DII-DUAL-IDENTITY-AUTHORITY-LAUNCH-CONTRACT.md), [customer storage modes](docs/architecture/DII-CUSTOMER-DEPLOYMENT-AND-STORAGE-MODES.md), and [storage-mode parity and state contract](docs/architecture/DII-STORAGE-MODE-PARITY-AND-STATE-CONTRACT.md) for governing decisions and release gates.

## Customer identity provider contract

Configure `IDENTITY_CUSTOMER_PROVIDER_MODULE` with an absolute or working-directory-relative module path and set `IDENTITY_CUSTOMER_TENANT_ID`. The module must export `createCustomerIdentityProvider({ tenantId, env })` (or a default factory). The factory returns an adapter implementing:

- `healthCheck(context)` (optional) — verify that the customer-owned identity source is reachable and usable; return `true` only when ready. If omitted, readiness does not require a provider health check. If supplied and it returns false or throws, `/health/ready` returns HTTP 503.
- `authenticate(credentials, context)` — verify credentials against the customer's existing database and return `{ subject, sessionToken, expiresAt, authTime? }`, or `null` for invalid credentials. Provider implementation failures are surfaced as a generic HTTP 503. Session tokens must be URL-safe opaque values of 40–128 characters; expiry must be a future timestamp.
- `verifySession(token, context)` — validate a customer-issued session and return `{ subject, expiresAt, authTime? }` or `null`. The adapter rejects expired or malformed session results.
- `revokeSession(token, context)` — revoke the session in the customer system.
- `getIdentity(subject, context)` — retrieve the customer-owned identity record with `subject` and an explicit `status` (`active`, `suspended` or `closed`), plus optional `email` and `displayName`.
- `updateProfile(subject, patch, context)` — update profile data in the customer system.

The adapter exposes the identity and authentication service interfaces expected by the protocol layer. It does not expose registration or account-status mutation: those remain customer-owned operations. The provider must never return password hashes, recovery secrets, MFA seeds, or other credential material in identity claims.

In customer-provider mode, the Metadusk PostgreSQL identity repository is explicitly rejected. The provider implementation is customer-specific; this repository does not provision or migrate customer databases.

## Signing-key provider integration

OAuth access tokens, OpenID Connect ID/access tokens and product-federation tokens use Ed25519 (EdDSA). The in-memory `Ed25519SigningKeyStore` is a development/test implementation only. For a customer-selected KMS/HSM or remote signing service, set `IDENTITY_SIGNING_KEY_PROVIDER_MODULE` to a trusted local ES module exporting `createSigningKeyProvider({ env })` (or a default factory). This is independent of the customer identity database and does not require customer credential storage.

The provider object must declare `contractVersion: "2.0.0"`; mismatched or missing versions are rejected at startup. Customer identity provider contract `2.0.0` requires `authenticate()` and `verifySession()` to return the original strict ISO-8601 `authTime`; the runtime does not synthesize it. Existing `1.x` providers must be explicitly upgraded and are rejected until they declare `2.0.0`. The provider contract requires:

- `getActiveKey()` — synchronously return `{ kid, publicJwk }` for the current Ed25519 signing key.
- `getPublicKeys()` — synchronously return the active key and still-valid previous public keys for JWKS publication and local verification. Retain old public keys until every token they signed has expired, including clock-skew allowance.
- `sign({ kid, signingInput })` — asynchronously sign the exact UTF-8 JWS signing input with the identified Ed25519 private key and return the 86-character base64url signature. Private key bytes must never leave the KMS/HSM.

Optional `rotate()` returns the new active `{ kid, publicJwk }`; rotation must publish the new public key before issuing tokens with it and retain old public keys through their token lifetime. Optional `healthCheck()` must return exactly `true`; it is an operational signal, not a substitute for signing and verification tests. Provider modules execute trusted local code and must be protected from untrusted modification.

The `ManagedEd25519SigningKeyStore` validates public-key metadata, rejects duplicate/unknown key IDs and malformed signatures, verifies JWTs locally against published public keys, and never requests or stores private key material. The interface is provider-neutral; no AWS, Azure, GCP or other KMS/HSM integration is activated by this batch. Production startup remains gated.

## Repository layout

- `apps/identity-core` — headless identity and protocol services
- `packages/dii-sdk` (`@metadusk/dii-sdk`) — DII identity, application, organisation and authorization client
- `packages/mts-sdk` (`@metadusk/mts-sdk`) — MTS verification client
- `packages/verification-sdk` — superseded private combined SDK retained only for compatibility
- `packages/verification-cli` (package `@metadusk/identity-cli`) — local configuration and developer CLI

## Development

Requires Node.js 24 or later. Run the identity-core tests with:

```sh
cd apps/identity-core
npm test
```

## Security and release status

For the current close-out priorities and evidence required to launch, see the [Finalization and launch roadmap](docs/operations/FINALIZATION-AND-LAUNCH-ROADMAP.md). New work is limited to closing those launch gates or fixing release-blocking defects.

Passing tests does not establish production readiness. Production remains blocked pending approved customer-provider implementations, secure signing-key management, operational controls and independent security testing. No customer database is provisioned or migrated by this repository. No external provider or production deployment is authorized by these changes.

## License

Proprietary. All rights reserved. Public repository visibility does not grant permission to use, copy, modify, distribute, sublicense or commercially exploit this software. See [LICENSE](LICENSE).


### Customer provider integration contract

The provider object must declare `contractVersion: "2.0.0"`; missing or mismatched versions are rejected before any customer identity operation. Customer identity provider contract `2.0.0` requires `authenticate()` and `verifySession()` to return the original strict ISO-8601 `authTime`; the runtime does not synthesize it. Existing `1.x` providers must be explicitly upgraded and are rejected until they declare `2.0.0`. Import `validateCustomerIdentityProvider` and `CUSTOMER_IDENTITY_PROVIDER_CONTRACT_VERSION` from the customer-provider module when building an integration. The validator checks the five required methods and reports optional capabilities such as `healthCheck`; it does not prescribe a database, schema, ORM, or credential format. `healthCheck(context)` is optional. Providers that omit it remain valid; providers that supply it must return exactly `true` for readiness. A false result or thrown error makes `/health/ready` return HTTP 503.


## Customer provider conformance

A reusable, non-destructive conformance runner is available from `apps/identity-core/src/customer-identity-provider-conformance.mjs`. It requires a dedicated test identity and checks the required provider contract, optional health check, credential authentication, identity lookup, session verification, session revocation and revocation enforcement. Its report excludes credentials, session tokens, identity claims and provider exception messages. Do not run it against real customer accounts or production data.

The TypeScript SDK accepts both signed JWT bearer tokens and customer-issued opaque session tokens in delegated mode. Use `getCurrentIdentity()` to resolve the current customer identity through the configured provider.


Customer authentication, session verification and revocation calls receive a limited request context containing the socket peer IP address and a user-agent string capped at 512 characters. Forwarded-IP headers, cookies, authorization headers and raw request objects are not passed to the adapter. The provider must treat the IP and user-agent as untrusted risk signals, not identity proof.


## Customer-owned account security lifecycle (Batch 11)

Delegated providers may implement optional account-security capabilities: `requestPasswordReset({email}, context)`, `completePasswordReset({token,newPassword}, context)`, `requestEmailVerification(subject, context)`, `completeEmailVerification({token}, context)`, `listSessions(subject, context)`, `revokeSession(subject, sessionId, context)`, `beginMfaEnrollment(subject, method, context)`, `beginMfaDisable(subject, method, context)`, `confirmMfaEnrollment(subject, challengeId, response, context)`, and `disableMfa(subject, method, response, context)`. They execute in the customer's systems; Metadusk Identity does not store passwords, reset tokens, verification tokens, MFA seeds, recovery codes, or customer session records.

Endpoints: `POST /v1/account-recovery/requests`, `POST /v1/account-recovery/complete`, `POST /v1/email-verification/requests`, `POST /v1/email-verification/complete`, `GET /v1/sessions`, `DELETE /v1/sessions/:sessionId`, `POST /v1/mfa/enrollments`, `POST /v1/mfa/enrollments/confirm`, and `POST /v1/mfa/disable/challenges` plus `POST /v1/mfa/disable`. Authenticated operations require the customer's bearer session. Recovery requests return a generic accepted response to reduce account enumeration. Unsupported optional capabilities return HTTP 501; no local fallback store is created. The customer provider must enforce MFA during its own `authenticate()` flow; enrollment endpoints alone do not force MFA at login.

For WebAuthn, `confirmMfaEnrollment` receives a bounded browser credential-creation JSON object (`id`, `rawId`, `type: public-key`, and `response.clientDataJSON` plus `response.attestationObject`); `beginMfaDisable` first returns a fresh customer-generated challenge and public options; the client submits its assertion to `disableMfa` with that challenge ID. `disableMfa` receives a credential assertion object containing `clientDataJSON`, `authenticatorData`, and `signature`. The adapter validates shape and size only. The customer provider must perform the WebAuthn cryptographic verification and enforce expected challenge, origin, RP ID, user binding, credential status and user-verification policy before enabling or disabling a factor. TOTP continues to use a short string proof. The provider must enforce enrolled MFA during its own authentication flow.
 Session metadata is allow-listed and excludes tokens, IP addresses, secrets, and provider-specific fields.


### Account-security rate limiting

The HTTP server accepts an optional `accountSecurityRateLimiter` integration callback. It receives `{ action, subject, requestContext }`; `subject` is null for unauthenticated recovery operations and is the authenticated tenant-scoped identity for signed-in operations. The request context contains only the socket peer IP and bounded user-agent. Recovery email addresses, reset tokens, passwords, MFA proofs, cookies and authorization headers are never passed to the limiter.

The callback must return exactly `true` to allow a request. A false or non-true result returns HTTP 429; a thrown error fails closed with HTTP 503. Use a shared/distributed limiter or an appropriately configured edge/WAF policy in production—never rely on process-local counters for multi-instance deployments. The callback is optional for development/test use; production remains release-gated until a production-grade rate-limit control is configured and verified.

The runtime can load this integration through `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE`. The module must export `createAccountSecurityRateLimiter({ env })` (or a default factory), which returns the async callback described above. Protect this trusted module and its configuration as production infrastructure. The callback must use a shared backend or edge control with atomic limits across instances; do not implement limits with per-process memory.


## Customer-owned metadata store (Batch 12)

When a customer identity provider is configured, the application, organisation, service-identity and trusted-resource registries must also be durable in that customer's own infrastructure. The service refuses to start in delegated customer-provider mode without `IDENTITY_CUSTOMER_METADATA_STORE_MODULE`; it never silently falls back to process-local metadata registries.

The module exports `createCustomerMetadataStore({ tenantId, env })` (or a default factory) and returns four grouped adapters:

- `applications`: `create`, `list`, `find`, `authenticate`, `rotate`, `revoke`.
- `organisations`: `create`, `find`, `listForIdentity`, `membership`, `members`, `addMember`, `updateRole`, `removeMember`.
- `serviceIdentities`: `create`, `find`, `authenticate`, `rotate`, `revoke`.
- `federation`: `create`, `list`, `find`, `findByAudience`, `revoke`.

Each method receives the normal registry arguments followed by a frozen `{ tenantId }` context. The provider owns durable storage, transactionality, tenant isolation, uniqueness constraints, credential/client-secret hashing, and atomic revocation behavior. Provider errors fail the operation; there is no in-memory fallback. The adapter does not receive customer passwords, password hashes, MFA secrets, recovery tokens or customer session tokens.

Set `IDENTITY_CUSTOMER_METADATA_STORE_MODULE` to the trusted local module path. It is independent of `IDENTITY_CUSTOMER_PROVIDER_MODULE`, but both must use the same tenant boundary. The provider object must declare `contractVersion: "1.1.0"`; its `oauthState` group must separately declare `contractVersion: "1.1.0"`. Missing or mismatched versions are rejected before runtime delegation. The metadata contract was introduced as version `1.0.0` and is now version `1.1.0` (Batch 13 adds the required `oauthState` group); import `validateCustomerMetadataStore` and `CUSTOMER_METADATA_STORE_CONTRACT_VERSION` from `apps/identity-core/src/customer-metadata-store.mjs`.

This adapter does not provision a database or choose a storage vendor. PostgreSQL remains optional, and no Metadusk-owned customer identity database is introduced. OAuth/OIDC transient protocol state and token-revocation persistence are now covered by Batch 13's customer-owned `oauthState` contract; real customer-store conformance and multi-instance concurrency verification remain required before production use.


## Customer-owned OAuth/OIDC durable state (Batch 13)

The customer metadata-store contract is version `1.1.0`. In addition to the application, organisation, service-identity and federation registries described above, customer-provider mode now requires an `oauthState` group implementing:

- `getConsent(identityId, clientId)` and `saveConsent(identityId, clientId, scopes)`
- `createPending(requestHash, request, expiresAt)` and `consumePending(requestHash, identityId)`
- `createAuthorizationCode(codeHash, record)` and `redeemAuthorizationCode(codeHash, expectedClientId, expectedRedirectUri)`
- `recordIssuedToken(jti, identityId, clientId, expiresAt)`
- `isTokenRevoked(jti)` and `revokeToken(jti, clientId, tokenUse, expiresAt)`
- `revokeConsent(identityId, clientId)`

Each method receives the immutable tenant context as its final argument. The customer implementation must enforce tenant isolation on every read and write; store only authorization-code and pending-consent hashes; expire pending requests and authorization codes; atomically consume each consent request and authorization code at most once; and make consent changes, issued-token recording and revocation race-safe across concurrent service instances. The store must persist token revocations at least until the corresponding token expiry and return a strict boolean from `isTokenRevoked`; non-boolean results are rejected and fail closed.

The runtime wires this delegated store to OIDC protocol state, OAuth/OIDC token-revocation checks, and product-federation token revocation. Federated tokens are recorded and checked through the same customer-owned revocation store; the federation HTTP revoke endpoint uses the durable asynchronous path. When a durable store is configured, synchronous OAuth and federation revocation methods reject calls rather than falling back to process-local revocation; callers must use the asynchronous durable methods. In customer-provider mode there is no process-local fallback for consent, pending authorization, authorization codes, issued-token tracking or revocation. Provider errors fail the request rather than silently accepting local state. The PostgreSQL development adapter remains available only in the optional PostgreSQL mode; no Metadusk-owned database is required.

The customer store is responsible for transactional guarantees equivalent to the PostgreSQL adapter: code redemption must be single-use under concurrency, pending consent consumption must be identity-bound and single-use, consent revocation must remove pending requests and unused codes and revoke all still-live issued tokens for that identity/client pair, and identity/client deactivation must invalidate outstanding protocol state and live tokens. Never store raw authorization codes, access tokens, client secrets, PKCE verifiers, or customer credentials in this metadata store.

Batch 13 does not activate a production provider or remove the production release gate. Provider conformance, end-to-end multi-instance race tests against a real customer store, and the final production deployment review remain required before production use.


### Batch 13 verification record

- Verified commit: `c30314f309ebccb01111de74663bb4899e017dfe`
- GitHub Actions run: [46589553765](https://github.com/Iamgetty/metadusk-identity/actions/runs/46589553765)
- Result: all five required jobs passed — identity-core unit/PostgreSQL integration tests, service typecheck/tests, SDK build/tests, CLI tests, and production-release-gate verification.
- This verification covers the code at the commit above. Any subsequent code or documentation commit must receive its own latest-head CI result before Batch 13 is considered complete.
- External customer-store conformance and multi-instance concurrency qualification remain outstanding; production remains gated.


## Self-hosted installation and operations (Batch 14)

Linux/systemd and Docker Compose staging references, environment template, provider preflight, readiness aggregation, graceful SIGINT/SIGTERM shutdown and Nginx TLS reverse-proxy example with access logging disabled for identity URLs are available under `apps/identity-core/deploy`. Start with [the self-hosted installation and operations guide](apps/identity-core/deploy/SELF-HOSTED.md). The reference service binds to loopback by default and uses a hardened non-root systemd unit. The PostgreSQL driver is now an optional dependency for delegated customer-provider deployments.

The preflight command is `cd apps/identity-core && npm run preflight`; after startup, `npm run smoke` checks local liveness and readiness. It requires Node.js 24+, staging mode, an HTTPS issuer, configured audiences, a tenant ID, customer identity and metadata adapters, a managed signing-key provider, a distributed rate limiter, and absolute readable provider-module paths that are not group-writable or world-writable, and stored beneath non-writable directories. It also requires explicit dependency health-check enforcement. The systemd profile binds only to IPv4/IPv6 loopback; the container profile binds inside its isolated network namespace and publishes only on host loopback. It does not execute provider modules or prove remote health.

Readiness now aggregates the customer identity provider, customer metadata store, managed signing-key provider, distributed rate limiter and PostgreSQL connectivity when that optional adapter is used. The self-hosted profile sets `IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true` and startup fails unless each external provider exposes its health-check method. Every configured check must return exactly `true`; failures return HTTP 503. SIGTERM/SIGINT stop the HTTP listener before closing the optional database pool. The HTTP server also applies bounded header/request/keep-alive timeouts and emits newline-delimited JSON request records containing only a generated request ID, method, status and duration—never URL paths, query strings, headers, IP addresses, identity claims or request bodies. Startup failures use constrained error codes rather than provider exception text.

This is a staging operations reference only. CI builds the delegated container image and validates the Docker Compose configuration. The production startup gate remains in force; no production deployment or infrastructure provisioning is performed by this batch.


### Batch 14 verification record

- Verified commit: `7838e53c89851bdaeefd551ae4b86e53991a6e64`
- GitHub Actions run: [46593009537](https://github.com/Iamgetty/metadusk-identity/actions/runs/46593009537)
- Result: all six required jobs passed — identity-core unit/PostgreSQL integration tests, service typecheck/tests, SDK build/tests, CLI tests, production-release-gate verification, and self-hosted container build plus Docker Compose validation.
- The container image was built successfully from the digest-pinned Node.js base image. The Compose configuration was parsed and validated; no container was deployed.
- The systemd and container profiles remain staging references. No production infrastructure was provisioned and no customer provider was activated.
- External customer-provider conformance, production KMS/HSM qualification, disaster-recovery exercises and independent security testing remain release gates.


## Production hardening and release readiness (Batch 15)

Batch 15 tracks the final production qualification work in the [100-task hardening checklist](docs/identity/BATCH-15-PRODUCTION-HARDENING.md) and the [provider capability and compatibility matrix](docs/identity/PROVIDER-CAPABILITY-MATRIX.md), and the [isolated customer-provider conformance guide](docs/identity/CUSTOMER-PROVIDER-CONFORMANCE.md). The checklist distinguishes implementation tasks from evidence that requires customer-owned systems, KMS/HSM services, disaster-recovery exercises or independent assessors. Those external tasks remain blocked until the relevant owner authorizes the work and supplies verifiable evidence.

Current provider contract versions are enforced at runtime: customer identity provider `2.0.0`, customer metadata store `1.1.0`, OAuth/OIDC state-store group `1.1.0`, and managed signing-key provider `1.0.0`. Missing or mismatched versions fail closed; the service does not infer compatibility or fall back to process-local state.


The signing-provider qualification command is `cd apps/identity-core && npm run conformance:signing`. It requires a customer-supplied non-production signing module, explicit `IDENTITY_ALLOW_CONFORMANCE_SIGNING=true` and `IDENTITY_ALLOW_CONFORMANCE_ROTATION=true`, and staging/test mode. It verifies public-only Ed25519 key metadata, synthetic signing/verification, tamper and wrong-algorithm rejection, provider outage handling and key-rotation overlap. It does not prove the customer's KMS/HSM custody, access policy, backup or compromise-recovery evidence.


## Independent service boundaries

Metadusk Identity contains two independently operable service domains:

- **DII — Digital Identity Infrastructure:** `services/identity-center/dii`. Owns identity authority, authentication, sessions, account security, organisations, authorization, applications, OAuth/OIDC and federation.
- **MTS — Metadusk Trust Services:** `services/trust-services/mts`. Owns verification products, provider orchestration, document/evidence workflows, screening and transaction trust.

Each service directory has its own `package.json`, `service.json` manifest and README, with commands to run, build or test its existing runtime. The implementation sources remain under `apps/identity-core` (DII) and `apps/verification` (MTS) for now. This preserves existing deployment, CI, migration and import paths while establishing separate service boundaries. Moving the runtime source trees or changing production deployment paths is a later, explicit migration—not part of creating these service directories.

### Run a service

From `services/identity-center/dii`:

```sh
npm run install:runtime
npm start
```

From `services/trust-services/mts`:

```sh
npm run install:runtime
npm run build
npm start
```

Both services require Node.js 24 or newer. Provider availability, persistence configuration and production readiness remain governed by each service's existing runtime configuration and release controls.


## MIVC — Metadusk Identity & Verification Center

This repository is the consolidated engineering workspace for **MIVC (Metadusk Identity & Verification Center)** and its seven service domains. MIVC defines the parent architecture and governance for identity, verification, credentials, signatures, trust transactions, identity governance, privacy and identity intelligence. It is an engineering/service domain, not a single monolithic runtime.

### MIVC service domains

| Service | Responsibility | Current source/workspace |
|---|---|---|
| **DII — Digital Identity Infrastructure (Metadusk Identity)** | Identity authority, identity lifecycle, authentication, sessions, MFA/security, organisations, authorization, applications and OAuth/OIDC | Runtime: `apps/identity-core`; service boundary: `services/identity-center/dii` |
| **MTS — Metadusk Trust Services** | Verification catalogue and orchestration, provider adapters, evidence/document workflows, screening and transaction trust | Runtime: `apps/verification`; service boundary: `services/trust-services/mts` |
| **Digital Credential Services** | Digital credential issuance, presentation, validation, exchange, status and revocation | `services/identity-center/digital-credential-services` — planned |
| **Digital Signature and Trust Transactions** | Digital signatures, digital seals, timestamps, signing workflows and trust transactions | `services/trust-services/digital-signature-and-trust-transactions` — planned |
| **Identity Governance and Administration** | Provisioning, deprovisioning, access reviews, roles, entitlements and governance | `services/identity-center/identity-governance-and-administration` — planned |
| **Identity Intelligence Services** | Duplicate/synthetic identity signals, anomaly detection and relationship intelligence | `services/identity-center/identity-intelligence-services` — planned |
| **Privacy and Consent Services** | Privacy preferences, consent lifecycle and data-sharing permissions | `services/identity-center/privacy-and-consent-services` — planned |

The five additional service directories are structural workspaces only; implementation has not started. Their creation does not imply operational enablement or production availability. DII and MTS retain their current runtime source locations for compatibility; their service-level directories define ownership and service commands.

### MIVC architecture and governance

- [Architecture and service boundaries](architecture/mivc-architecture-and-service-boundaries.md)
- [Service and capability register](governance/service-capability-register.md)

All service domains remain headless and API-first, with explicit contracts and provider-neutral integration boundaries. DII supports four technical storage/state arrangements—standalone with no connected database, customer-owned database, MIS, and optional DII State Authority. Crossed with delegated and first-party identity authority, these form eight required profiles. Every profile must pass the same 18-check identification capability and assurance conformance suite; no mode may silently fall back to hidden or process-local durable state. Identity authority and persistence are independent: each profile must use only its explicitly configured persistence boundary. DII State Authority is opt-in and never a hidden dependency of another arrangement.

A service directory marked planned is not a claim that the service is implemented. Do not merge or deploy without explicit approval.
