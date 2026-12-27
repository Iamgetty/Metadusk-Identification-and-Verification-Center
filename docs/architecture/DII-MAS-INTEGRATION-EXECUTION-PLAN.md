> **Superseded for current first-party DII launch (2026-12-27):** this plan predates the owner-approved DII State Authority architecture and contains older no-State-Authority assumptions. Use [ADR — first-party standalone through DII State Authority](ADR-DII-FIRST-PARTY-STATE-AUTHORITY.md) and the [canonical DII launch path](../launch/DII-CANONICAL-LAUNCH-PATH.md) as the source of truth. MAS remains an independent product and must not be merged into DII.

# DII–MAS integration execution plan

**Status:** Engineering execution plan; not an API specification or deployment authorization.  
**Baseline reviewed:** DII `main` at `5d45bea1da7fc765ed868a732208417ab1af99b7`.  
**Related work:** DII PRs #271, #272 and #273; MAS PRs #2–#6 (all review status must be checked independently).

## 1. Objective

Move authentication credential ownership and authentication-token issuance from DII to the Metadusk Authentication System (MAS), while keeping identity authority and authorization decisions in DII.

This plan records the current DII implementation points and the order in which they must be migrated. It deliberately does not invent MAS HTTP paths, request schemas, token claims, issuer values, signing algorithms, token lifetimes, or transport details. Those belong in a reviewed, versioned DII–MAS API contract before runtime integration begins.

## 2. Ownership boundary

### DII remains authoritative for

- Immutable identity subject references and identity lifecycle/status.
- Identity attributes and proofing/verification evidence and decisions.
- Organisation relationships and membership.
- Application and service-principal registration metadata that is not secret material.
- Tenant/resource authorization policy and current authorization decisions.
- Identity-to-tenant and identity-to-application/service authorization bindings.

### MAS becomes authoritative for

- Password verifiers, passkeys, MFA factors and authentication credentials.
- Application and service-client secrets and their enrollment, verification, rotation and revocation.
- Authentication challenges, assurance/risk evaluation and authentication sessions.
- Refresh tokens, OAuth/OIDC token issuance, signing, validation and revocation.
- Signing keys and JWKS publication for MAS-issued tokens.

### Storage constraints

- MIS is not a credential vault or authentication authority.
- DII remains zero-database for its launch profile; no DII-owned database or hidden durable state authority is introduced.
- Customer-supplied storage remains an optional customer-selected plug-in where supported. It is not a new mandatory DII launch dependency.
- This migration must not introduce a fourth mandatory state authority or change the six-profile launch gate.

## 3. Current DII implementation points (main baseline)

The following code paths were inspected on the baseline commit above.

| File | Current responsibility to migrate or retain |
|---|---|
| `apps/identity-core/src/index.mjs` | Constructs application and service-identity registries, constructs the native DII OAuth/OIDC provider, and wires OAuth/OIDC/federation services into the HTTP server. |
| `apps/identity-core/src/application-registry.mjs` | Generates confidential application secrets, stores SHA-256 secret hashes in the registry, authenticates secrets, rotates secrets and revokes applications. |
| `apps/identity-core/src/service-identity-registry.mjs` | Generates service-identity secrets, stores SHA-256 secret hashes, authenticates, rotates and revokes them. |
| `apps/identity-core/src/native-identity-provider.mjs` | Constructs DII-local `OAuthAuthorizationServer` and `OpenIdConnectServer` instances using DII signing keys and state stores. |
| `apps/identity-core/src/oauth-server.mjs` | Implements DII-local OAuth client-credentials token issuance, validation, introspection and revocation. |
| `apps/identity-core/src/oidc-server.mjs` | Implements DII-local OIDC authorization-code and refresh-token flows, consent and session-related protocol state. |
| `apps/identity-core/src/http-server.mjs` | Exposes token, JWKS, introspection, revocation, authorization, federation and application/service-identity management routes. It calls local registries and local OAuth/OIDC services for credential verification and token operations. |

### Route-level migration map

- `POST /oauth2/token` with `client_credentials`: currently calls `oauthServer.issueClientCredentials()`. MAS must own client authentication and token issuance; DII must supply or authorize the tenant/subject/scope binding through the agreed contract.
- `POST /oauth2/introspect`: currently authenticates application/service secrets through DII registries and introspects with the DII OAuth server. Token validation/introspection must move to the MAS contract.
- `POST /oauth2/revoke`: currently authenticates the client through DII registries and revokes through DII OAuth/OIDC services. MAS must own token/client revocation.
- `GET /oauth2/jwks` and OAuth/OIDC discovery: currently aggregate or expose DII-local signing material and metadata. They must not advertise DII as issuer for tokens that MAS issues; discovery and JWKS ownership must follow the approved MAS issuer design.
- `POST /oauth2/federation/revoke` and token exchange: currently include DII application-secret authentication and DII federation token handling. These flows need explicit contract treatment; do not assume they can be removed or redirected without preserving federation semantics.
- `/v1/applications` and application secret rotation: DII currently manages registration and secret lifecycle through the application registry. Keep non-secret registration metadata and authorization configuration in DII; move secret enrollment/rotation/authentication to MAS.
- `/v1/organisations/{id}/service-identities` and service-secret rotation: keep service-principal metadata, organisation binding and scope policy in DII; move service credential lifecycle and authentication to MAS.
- OIDC authorization, consent and refresh-token routes: DII currently uses its native OIDC server and DII authentication session. These are not safely migrated by changing only the client-credentials endpoint. MAS must own authentication sessions and protocol tokens while DII remains the source of identity and authorization decisions.

The DII HTTP surface and the existing external/customer federation connectors must be assessed route-by-route during implementation. Do not conflate inbound social/enterprise identity federation with MAS acting as the authentication authority for Metadusk applications.

## 4. Required migration phases

### Phase A — freeze and approve the protocol contract

Before implementation, publish a versioned contract that defines:

- MAS credential-provider operations and error semantics.
- DII subject-resolution and current-authorization decision operations.
- Tenant, application, service-principal, audience and scope binding rules.
- Authentication assurance/context passed to DII and returned to MAS.
- Service-to-service authentication and message integrity (for example, whether mutual TLS plus a signed, audience-bound authorization assertion is required).
- MAS issuer identifier, token profile/claims, supported algorithms, key rotation, JWKS behavior, expiry, refresh, introspection and revocation semantics.
- Idempotency, replay protection, timeouts, retry rules, audit events and fail-closed behavior.
- Version negotiation and backward-compatibility/deprecation policy.

All concrete endpoint paths, schemas and cryptographic parameters remain **TBD pending contract review**. Do not implement guessed values.

### Current contract artifact — draft v0.1

MAS PR #5 now carries a transport-neutral draft at `api/contracts/dii-mas/v0.1/`:

- `messages.schema.json` defines the subject-resolution request/response and authorization-decision request/response payload shapes.
- `README.md` records message direction, fail-closed semantics, request/response matching rules and unresolved security decisions.

This is a draft for joint review, not an approved production API. It does not define HTTP/RPC paths, service authentication, message signatures, token claims, issuer values, cryptographic algorithms or token lifetimes. DII implementation must not consume these schemas as a released contract until both repository owners approve the version and the transport/integrity profile.

The schemas require DII subject-resolution responses to identify the tenant and subject lifecycle status. Authorization decisions echo the tenant, subject, client, audience and resource context, and include granted scopes, policy version and a validity interval. DII remains the only authority that can produce the subject/lifecycle and authorization decisions. MAS must validate every echoed context value and enforce that granted scopes are a subset of requested scopes before it can issue a token.


### Additional DII registration hand-off — draft v0.1

MAS PR #5 has been extended with `IdentityRegistrationRequest` and `IdentityRegistrationResponse` in the DII–MAS logical message schema.

The intended sequence is:

1. The client submits identity attributes and a proposed credential to a future MAS-owned enrollment flow. MAS validates the credential and holds its raw value only transiently.
2. Before hashing or persisting the credential, MAS sends DII a credential-free identity registration request containing tenant, client, person type, opaque registration idempotency reference, email and display name.
3. DII creates the identity subject and returns DII-issued non-secret principal and immutable subject references.
4. MAS hashes and persists the credential against the returned DII subject reference using the separate MAS credential-enrollment contract.

The contract requires same-request idempotency, rejects reuse of an idempotency reference with changed content, and returns a privacy-safe conflict for a duplicate normalized email submitted under a different request reference. Conflict/rejection responses must not disclose an existing subject or principal reference. The first version is limited to person identities; organisation and service-principal registration require separate contracts.

MAS PR #6 now contains an internal registration orchestration foundation. It sends only the credential-free identity message to DII, then binds the returned DII subject reference to a MAS-owned password verifier. The service uses a stable registration/enrollment reference to recover retries and never sends the password or verifier to DII. This is a unit-tested internal module only; it has no production transport, authenticated DII adapter or durable credential implementation.

This is still a transport-neutral draft. It does not establish who authenticates the MAS service call, message integrity, endpoint paths, or durable idempotency storage. The separate MAS credential-enrollment contract currently requires an established DII subject but does not yet define durable idempotency for credential-enrollment retries. If DII creates an identity and MAS credential persistence then fails, the same registration reference must recover the same DII subject and MAS must safely retry credential creation. Close that contract gap before runtime implementation.

**Important current-code finding:** DII's inspected `POST /v1/identities` route currently passes a password to `IdentityService.register()`; that service hashes it locally and the identity repository stores the resulting password hash. This violates the target ownership boundary. The route and service must be refactored so DII accepts only an authenticated MAS registration request and never receives or stores password verifier material. Do not qualify the current first-party registration path or map it to a passing runner until that refactor and its negative credential-leakage tests are complete.

### Additional MAS contract artifact — password credential lifecycle v0.1

MAS PR #6 now includes a separate draft at `api/contracts/mas-credentials/v0.1/`:

- `messages.schema.json` defines password credential enrollment, password change, credential disablement and non-secret mutation receipts.
- `README.md` documents transient password handling, tenant/subject binding, expected-version mutation and unresolved transport/security requirements.

This is a MAS-owned credential lifecycle slice, not a complete login/authentication API. It does not define password authentication initiation, MFA/passkey challenges, sessions, refresh tokens, access-token issuance, issuer/JWKS or transport paths. It is not yet approved for production use. DII must not call these draft schemas as a runtime API; the MAS and DII owners must approve the subject-binding and service-authentication model first. The DII–MAS subject-resolution/authorization messages remain separately defined in MAS PR #5.


### Additional MAS contract artifact — password verification step v0.1

MAS PR #6 also carries a separate draft at `api/contracts/mas-authentication/v0.1/`:

- `password-messages.schema.json` defines an internal password-verification request and result.
- `README.md` makes clear that `password_verified` is only one factor result, not completed authentication, authorization, session creation or token issuance. A step-up result carries an opaque MAS challenge reference; denial is generic.

The sequence requires MAS to resolve the principal through DII first, bind tenant/client/subject context, verify the password, complete any required step-up, obtain a current DII authorization decision, durably create MAS session/refresh state and then use a separately approved token contract. This draft does not define the remaining MFA, session, refresh, token, transport or service-authentication APIs. It is not approved for production use.


### Additional MAS contract artifact — session and refresh lifecycle v0.1

MAS PR #6 now includes `api/contracts/mas-authentication/v0.1/session-refresh-messages.schema.json` and its README. The draft covers session persistence after completed authentication and DII authorization, refresh-token rotation, session revocation and refresh-family revocation. It requires digest-only refresh-token persistence, atomic consume-and-successor creation, replay detection, and durable cross-instance revocation. It does not define access-token issuance, issuer/JWKS, public routes, transport, or idempotent recovery after a committed rotation with a lost response. The contract is not approved for production use and must not be treated as an operational API.





### MAS TOTP step-up orchestration implementation note

MAS PR #6 now includes an internal `TotpStepUpService`. It validates the pending challenge's tenant, subject, client, authentication-request, factor, purpose and expiry; resolves an active TOTP authenticator; requests secret decryption through an injected provider; verifies the code using the RFC 6238 primitive and an explicitly configured clock-window policy; rejects a time-step already accepted by the authenticator; then submits a single atomic commit request.

The commit port requires one durable transaction to re-check challenge state and bindings, compare-and-set authenticator version/replay state, consume the challenge and append a secret-free success event to a durable audit outbox. The service returns a factor-only `step_up_verified` result. It does not create a session, issue a token, perform DII authorization or establish a production endpoint.

This is orchestration plus an adapter contract, not a qualified database transaction. No production persistence adapter, secret-envelope decryptor, WebAuthn verifier or distributed concurrency proof exists yet. DII must continue to delegate all MFA and authenticator state to MAS.

### MAS durable MFA replay-state contract note

MAS PR #6 further tightens its adapter boundary: step-up challenge records and consumption are bound to tenant, subject, client, authentication request, factor type and purpose. TOTP authenticators carry explicit algorithm/digits/period metadata and a durable last-accepted time-step; authenticator updates use expected-version compare-and-set to support replay-safe updates across instances. The MAS unit suite validates these record and mutation shapes.

This remains an adapter contract, not evidence of an implemented durable store. No challenge adapter, replay-state transaction, envelope decryption integration or WebAuthn verifier has been qualified. DII continues to delegate MFA entirely to MAS and must not persist these authentication secrets or states.

### MAS TOTP primitive implementation note

MAS PR #6 now includes a policy-driven RFC 6238 TOTP primitive, verified against the published SHA-1, SHA-256 and SHA-512 vectors. It requires explicit caller-supplied algorithm, digit count, period and accepted time-window policy; no product defaults have been selected. The secret must already have been decrypted into a transient Buffer by an approved secret-provider boundary.

This does not complete MFA: MAS still needs active authenticator lookup, envelope decryption integration, durable last-accepted-time-step/replay protection, atomic challenge consumption, and WebAuthn assertion verification. No DII integration or production endpoint is implied.

### MAS password-factor orchestration implementation note

MAS PR #6 now contains an initial, unit-tested internal orchestration service at `packages/authentication/src/password-authentication-service.mjs`. It calls the DII subject-resolution port before credential lookup, binds the tenant/client/subject context, verifies the password factor, applies injected abuse/risk decisions, and requests a context-bound step-up challenge when required. Denial responses omit subject/challenge references to reduce account enumeration.

This is an internal service module only. It has no HTTP/RPC endpoint, no production DII client/transport, no durable credential adapter, no distributed abuse-control implementation, no completed MFA verifier, no DII authorization call, no session creation and no token issuance. DII integration remains blocked until the versioned service-authentication/transport and authorization-decision integrity model is approved and implemented.

### Phase B — implement MAS runtime

MAS must provide, behind its own trust boundary:

1. A versioned authentication API and credential-provider interface.
2. A production persistence adapter selected through a separately reviewed authority decision; no process-local production persistence.
3. Password/passkey/MFA credential verification and enrollment lifecycle.
4. Application and service credential enrollment, authentication, rotation and revocation.
5. Authentication session and refresh-token lifecycle.
6. Token issuance, signing, validation, revocation and JWKS publication.
7. Rate limiting, abuse controls, audit-safe logging, health/readiness checks and key-rotation procedures.
8. Contract tests and tenant-isolation/security tests.

The current MAS credentials package is a foundation only. Its abstract repository port and Argon2id primitive do not constitute a running authentication service or production persistence adapter.

### Phase C — add a DII MAS provider adapter

Add a dedicated, versioned MAS client/provider boundary to DII. It must:

- Load only from explicit, validated configuration.
- Authenticate DII-to-MAS using the reviewed service identity mechanism.
- Verify response authenticity, audience, version and freshness.
- Enforce bounded timeouts and safe retry rules.
- Fail closed when MAS is unavailable, misconfigured, stale or returns an ambiguous result.
- Expose health/readiness and non-sensitive capability information.
- Never fall back to DII-local credential verification or token issuance in production.
- Keep DII authorization decisions authoritative and current.

Do not add a local in-memory or durable substitute for MAS credentials, sessions or tokens.

### Phase D — migrate all affected DII routes together

Migrate the complete set of affected paths as one coherent release:

- Application client-secret enrollment and rotation.
- Service-client credential enrollment and rotation.
- Client-credentials authentication and token issuance.
- Introspection, token validation and revocation.
- JWKS and issuer/discovery metadata.
- OIDC authorization-code, consent and refresh-token flows.
- Federation/token-exchange paths that currently rely on DII-owned client secrets or DII-issued tokens.
- Identity disablement and organisation/membership changes so stale MAS sessions/tokens cannot retain authorization.

DII must not issue a second token family in parallel after the migration. Any temporary compatibility mode must be explicitly bounded, observable, time-limited and excluded from production launch qualification.

### Phase E — remove obsolete DII authentication ownership

After all routes are migrated and compatibility has been retired:

- Remove DII-local application/service secret generation, verifier storage, authentication and rotation.
- Remove DII-local OAuth/OIDC token issuance, signing, refresh-token and revocation ownership.
- Remove unused local signing-key and protocol-state dependencies only after verifying no remaining DII-owned protocol needs them.
- Retain DII identity lifecycle, proofing, organisation relationships, application/service registration metadata and authorization policy.
- Update capability discovery and documentation so they report the actual MAS-backed capabilities, not legacy local implementations.

### Phase F — qualify and cut over

Required evidence before launch:

- MAS and DII contract tests pass against the real integration, not only mocks.
- Tenant isolation and cross-tenant negative tests pass.
- Disabled/deleted identity and changed membership/policy promptly prevent new authorization and invalidate or constrain existing tokens according to the approved contract.
- MAS outage, timeout, stale policy, replay, invalid signature, key rotation and ambiguous response tests all fail closed.
- No DII application/service credential verifier or DII-issued production access token remains.
- Six DII storage/identity-authority profiles remain qualified under the existing launch gate.
- No fourth mandatory authority, DII-owned database or MIS credential storage has been introduced.
- Dedicated DII AWS runtime and dedicated Cloudflare origin are deployed and healthy before any DII-only route cutover.
- MTS shared infrastructure and routing remain unchanged.

## 5. Acceptance checklist

- [ ] Versioned DII–MAS API contract approved.
- [ ] MAS production persistence authority and operational ownership approved.
- [ ] MAS runtime, health checks, audit controls and key rotation implemented.
- [ ] DII MAS provider adapter implemented with fail-closed behavior.
- [ ] Application/service credential lifecycle delegated to MAS.
- [ ] OAuth/OIDC token and session ownership delegated to MAS.
- [ ] DII authorization remains authoritative and is checked before token issuance.
- [ ] Federation and token-exchange compatibility explicitly tested.
- [ ] Legacy DII credential and token code removed or proven unreachable and disabled in production.
- [ ] Cross-service security and failure-injection tests pass.
- [ ] Six-profile DII launch qualification passes.
- [ ] Dedicated AWS/Cloudflare production runtime is healthy.
- [ ] No production deployment or shared DII/MTS routing change occurs without explicit approval.

## 6. Non-goals and safeguards

This plan does not authorize a production deployment, merge, AWS change, Cloudflare change, database provisioning, new secret creation or modification of shared DII/MTS infrastructure. It does not select a MAS database or define an unreviewed MAS API. It is an execution map to prevent partial migration and repeated audits of the same code paths.

### DII registration implementation gate — source-level conformance findings

A second source inspection of the current DII `main` baseline confirms that the registration hand-off requires more than removing the password field from the HTTP handler:

- `IdentityService.register()` currently accepts `{ email, displayName, password }`, applies the DII password policy, calls the local password hasher and passes `passwordHash` to the repository.
- `InMemoryIdentityRepository.create()` persists that verifier in its process-local identity record. The adapter is explicitly documented as local-development/test-only; it is not a durable production identity store.
- The current identity record and registration repository API do not model `tenantId`, `clientId`, `registrationRequestRef`, a DII-issued `principalRef`, or a stable idempotency lookup. The existing email uniqueness check is process-local and cannot establish cross-instance idempotency.
- The HTTP server's existing first-party registration route invokes this local registration service. There is no trusted MAS caller context, service authentication verifier, message-integrity verifier or credential-free registration handler in the inspected baseline.
- The MAS v0.1 schema and README agree on the required sequence: MAS sends identity attributes before MAS hashes/persists the password credential. The schema itself does not authenticate the sender, and the MAS registration module explicitly expects an injected DII adapter implementing the separately approved trusted service channel.

Accordingly, the DII implementation must be split into these independently testable pieces:

1. **Contract validator (pure, no network):** validate the exact v0.1 request/response shape, reject unknown properties, normalize email consistently, and reject any credential-bearing property. Keep the version pinned to the reviewed schema; do not hand-roll a second divergent schema.
2. **Trusted-call boundary:** a server-side verifier must establish the MAS service identity, audience, message integrity, freshness and replay/idempotency context before the registration service is invoked. This remains blocked until DII and MAS approve the transport and integrity profile. Do not expose an unauthenticated `POST` route or trust a caller-supplied `isMas` flag.
3. **Identity registration port:** accept only validated tenant/client/registration reference and identity attributes. It must never accept a password, password verifier, authenticator, recovery code, session, refresh token or bearer token.
4. **Durable idempotency and uniqueness semantics:** same tenant/client/reference plus same normalized payload returns the same DII-issued principal and subject references; same reference with changed payload fails closed; duplicate normalized email under a different reference returns a generic conflict without exposing the existing identity. The implementation must provide cross-instance atomicity, not a process-local map or lock.
5. **Persistence-profile compatibility:** the adapter must be available only where the selected DII identity authority/profile already provides an approved identity-state authority. It must not silently turn the zero-database standalone profile into a database-backed profile, add KV/DO/R2/process-local durable state, or make MIS a credential/identity authority. The six-profile launch gate remains authoritative.
6. **Coordinated retirement:** the current first-party password registration and local authentication path cannot be removed independently. Registration cutover must be coordinated with MAS password enrollment/authentication, session and recovery ownership, MFA, account deletion, identity status propagation, and the OAuth/OIDC route migration. Until then, the existing path remains a known ownership mismatch and must not be represented as MAS-integrated.

#### Required DII acceptance tests

- A valid trusted MAS request creates one identity and returns only DII-issued non-secret references.
- Missing, invalid, expired, wrong-audience, wrong-service, tampered or replayed service context is rejected before identity mutation.
- Requests containing `password`, `passwordHash`, `verifier`, `passkey`, `authenticator`, `recoveryCode`, `session`, `refreshToken` or other unapproved fields are rejected; none appear in persistence, logs or audit events.
- Exact retry across separate service instances returns the same references without creating a second identity.
- Reusing the same idempotency reference with changed normalized attributes fails closed.
- Duplicate normalized email under another reference returns a generic conflict and leaks no existing identity identifiers or status.
- Tenant/client mismatch cannot resolve or mutate an identity.
- The implementation is exercised against each supported profile/authority combination; unsupported profile combinations remain explicitly unqualified rather than falling back to ephemeral state.

**Current decision:** do not implement or expose the trusted MAS endpoint until service authentication and message-integrity semantics are jointly approved. Pure schema validation and isolated unit tests may proceed without that decision; any persistence adapter or production route must wait for the applicable profile and durable idempotency authority to be established.
