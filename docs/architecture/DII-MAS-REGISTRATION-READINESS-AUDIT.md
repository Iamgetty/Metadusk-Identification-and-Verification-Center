# DII–MAS identity registration readiness audit

**Date:** 2026-12-17  
**Status:** Read-only implementation audit. Registration integration remains blocked; no route or persistence changes are authorized by this record.  
**Scope:** Compare the merged MAS registration contract/service with the current DII registration implementation and the transport-neutral prototype in PR #277.

## Executive finding

The MAS–DII registration contract and MAS orchestration foundation exist, and the new signed-message adapters provide transport-neutral request/response processing. They are not yet connected to a usable DII registration service.

The DII HTTP server is dependency-injected: `POST /v1/identities` forwards its JSON body to the supplied `identityService.register`. The built-in `IdentityService.register` implementation accepts a password, hashes it and passes a local `passwordHash` to its repository. The route does not invoke the new MAS signature verifier or implement the MAS v0.1 request/response contract. This source audit does not establish which exact identity-service implementation is injected into a deployed instance.

The built-in DII `InMemoryIdentityRepository` is explicitly a development/test-only process-memory adapter; it cannot provide durable, cross-instance registration idempotency. The endpoint state-authority matrix defines customer-provider and optional customer-database modes, with local memory only for development/test and legacy first-party PostgreSQL marked non-default. The six-profile gate still has no first-party `identity.registration` runner mapping. This does not prove that a configured customer-provider adapter lacks idempotency; it means no qualified mapping has been demonstrated for every required launch profile. MAS also has no approved production credential persistence adapter or selected persistence authority.

**Therefore: do not wire MAS registration to the existing DII route and do not add a new registration endpoint yet.** Doing so would either preserve DII-owned password handling or create an unqualified state/idempotency path.

## Evidence from the merged MAS contract and implementation

### MAS logical contract v0.1

Source: MAS `api/contracts/dii-mas/v0.1/README.md` and `api/contracts/dii-mas/v0.1/messages.schema.json`.

- `IdentityRegistrationRequest` is MAS → DII, credential-free, and contains tenant/client context, `principalType: person`, an opaque MAS-generated `registrationRequestRef`, and identity email/display name only.
- The response statuses are `created`, `already_processed`, `conflict` and `rejected`.
- Only successful responses may contain DII-issued `principalRef` and `subjectRef`; conflicts/rejections must not disclose them.
- The contract requires the same request reference and same normalized request to recover the original result; same reference with changed content must conflict.
- The contract explicitly says the schema does not define an HTTP path, transport authentication or signatures.

### MAS registration orchestration

Source: MAS `packages/authentication/src/identity-registration-service.mjs`.

- The service sends identity attributes to an injected `identityRegistrar.registerIdentity` port before it creates the password verifier.
- It then stores the credential against the DII subject reference and the same enrollment reference.
- Retry recovery requires a tenant-scoped `findPasswordCredentialByEnrollmentRequest` lookup and durable uniqueness for tenant + enrollment reference.
- The service returns a generic pending result on DII, persistence or audit failures so the same reference can be retried.

Source: MAS `packages/credentials/src/credential-repository.mjs` and `docs/architecture/MAS-PERSISTENCE-ARCHITECTURE-DECISION.md`.

- `CredentialRepository` is an interface with unimplemented methods; its contract requires atomic, durable, cross-instance uniqueness.
- The MAS persistence ADR explicitly states that no persistence authority is selected or approved.
- MAS credential enrollment is therefore not production-qualified.

## Evidence from current DII main

### Existing first-party route

Source: DII `apps/identity-core/src/http-server.mjs`.

- `POST /v1/identities` reads a JSON body, applies the account-security rate limiter, and calls the injected `identityService.register(body)`.
- The route does not invoke `processVerifiedMasRequest`, a MAS registrar port, or the MAS v0.1 registration schema validator.
- The built-in `IdentityService.register` requires a password; the HTTP server source alone does not prove the production dependency wiring or whether a customer provider is injected.

### Existing identity service and repository

Source: DII `apps/identity-core/src/identity-service.mjs`.

- `IdentityService.register` requires a password, validates it, hashes it with `hashPassword`, and passes `passwordHash` to the repository.
- This is incompatible with the approved ownership boundary in which MAS owns password verifiers and DII receives identity attributes only.

Source: DII `apps/identity-core/src/identity-repository.mjs`.

- `InMemoryIdentityRepository` stores records in process-local Maps.
- Its source comment explicitly limits it to local development and tests; it is not a production persistence implementation.
- It does not implement atomic `registrationRequestRef` reservation, normalized-payload matching or cross-instance recovery. The matrix allows configured customer identity/database authorities in their respective modes, but the first-party runner mapping remains unresolved.

### New prototype boundary

Source: DII PR #277 `apps/identity-core/src/dii-mas/http-message-signatures.mjs`.

- `processVerifiedMasRequest` verifies the signed request, preflights response signing, and invokes an injected `authorizeAndApply` callback only after verification.
- The callback is responsible for DII authorization and atomic idempotency through the selected identity authority.
- The function prepares a signed response but does not create a route, select an endpoint path, or provide durable state.
- It is not imported by the Identity Core HTTP server entry point. The prototype remains isolated and test-only.

## State-authority blocker

The DII launch gate remains six profiles (three storage modes × two identity authorities). The `identity.registration` runner mapping exists for delegated identity authority but not first-party authority. No qualified first-party durable identity registration state or atomic request-reference authority is available under the zero-DII-database/no-fourth-authority rule.

The current process-memory repository is not an acceptable substitute. Do not add KV, Durable Object SQLite, R2, a local database, process-memory cache or a new mandatory service to simulate durable idempotency.

## Decision and prohibited shortcuts

Until the authority and persistence gates are closed:

1. Do not route MAS registration into `POST /v1/identities`; that route still accepts passwords and writes DII-local password hashes.
2. Do not remove DII password handling in isolation; the migration must coordinate registration, password verification, passkeys/MFA, sessions, refresh tokens and token issuance with MAS.
3. Do not use the in-memory repository for cross-instance registration or replay/idempotency.
4. Do not add a registration endpoint or choose its path through this prototype.
5. Do not claim MAS credential persistence or DII registration idempotency is production-ready.
6. Do not introduce a fourth state authority or use MIS as an authentication/credential store.

## Required sequence before registration integration

1. Close the six-profile `identity.registration` mapping gap, including the first-party authority case, without weakening the launch gate.
2. Define the DII credential-free registration service port. It must accept no password, password hash, authenticator, session or token material.
3. Select and qualify the already-approved identity authority for atomic `registrationRequestRef` handling. The identity create, normalized-payload digest binding and idempotency result must be committed atomically by that same authority.
4. Prove exact retry returns the same DII references; changed content under the same reference conflicts without disclosing an existing identity; duplicate normalized email under a different reference returns a privacy-safe conflict.
5. Select and qualify an MAS durable credential adapter with tenant + enrollment-reference atomic uniqueness and lost-response recovery.
6. Add a MAS registrar adapter over `sendSignedDiiRequest` using a caller-supplied request target; do not invent an endpoint path here.
7. Integrate the DII callback only after steps 1–6, then run end-to-end failure/retry tests across every launch profile and obtain independent security review.

## Change record

This is a read-only audit document. It changes no runtime code, route, database, provider, IAM, secret, key/certificate, AWS/Cloudflare resource, MTS or TradeMate resource. It does not approve production activation.
