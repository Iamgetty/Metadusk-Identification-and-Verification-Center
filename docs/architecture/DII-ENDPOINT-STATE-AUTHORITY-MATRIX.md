# DII endpoint state and authority matrix

**Status:** Consolidation design record  
**Effective:** 2026-12-06  
**Purpose:** Make database requirements explicit per API capability so optional customer database integration is never confused with a DII-wide prerequisite.

## Storage-mode parity requirement

The API matrix below describes the current authority and state-provider boundaries; it does not grant permission to downgrade capabilities in a storage mode. DII's three customer storage choices are: (1) standalone with no connected database, (2) customer-owned database, and (3) Metadusk MIS when released. All three must pass the same identity/identification capability and assurance suite. Storage changes state custody and durability responsibility only.

The no-database mode is not qualified for full parity merely because delegated identity can call a customer authority or because a local preview can register an in-memory identity. The first-party ephemeral preview explicitly lacks durable MFA and does not establish production-grade recovery, revocation or audit/history. See [DII storage-mode parity and state contract](DII-STORAGE-MODE-PARITY-AND-STATE-CONTRACT.md). TradeMate explicitly selects Choice 2 with TradeMate-owned PostgreSQL.

## 1. Operating modes

| Mode | Identity/session authority | Metadata/OAuth authority | Database requirement |
|---|---|---|---|
| Delegated customer-provider mode | Configured customer identity provider | Configured customer metadata/OAuth state provider | No database required by DII; providers may be remote APIs or customer-controlled systems |
| Optional customer-database authentication mode | Configured customer database adapter | Configured customer metadata/OAuth state provider, which may use the same customer-owned DB through a separate adapter | Optional customer-owned DB; only used when the customer explicitly configures the adapter |
| Local development/test mode | In-memory repositories and session services | In-memory registries/state | No database required; not a durable multi-instance production authority |
| Legacy first-party PostgreSQL mode | Historical Metadusk-owned PostgreSQL repositories/account-security | Historical PostgreSQL metadata/OAuth persistence | Legacy/non-default profile; not the supported default and not a DII prerequisite. Do not activate without separate explicit architecture approval |

DII must never silently switch modes. If the selected authority is unavailable, fail closed for operations that depend on it. Do not fall back to process-local memory, a Metadusk database or an unapproved storage system.

## 2. DII capability matrix

| API family / routes | Authority and state owner | Database-free mode | Optional customer DB mode | Security/consistency requirement |
|---|---|---|---|---|
| Liveness/readiness: /health/live, /health/ready | Process health plus configured provider health checks | Supported | Supported | Liveness is not dependency health; readiness requires exact true from configured required providers |
| Identity registration/profile: /v1/identities, /v1/identities/me | Customer identity provider or customer DB authentication provider; local in-memory only for dev/test | Supported through configured customer authority; local dev/test can use memory | Supported through customer adapter | Tenant binding, status checks, field allow-listing, no credential disclosure |
| Login/session create: /v1/sessions | Customer identity/session provider or customer DB authentication provider | Supported through delegated provider; no DII database | Supported using customer-owned credential/session tables | Auth time must come from customer session record; session token raw value never stored; only digest is passed to customer DB |
| MFA login: /v1/sessions/mfa and /v1/sessions/mfa/verify | Customer account-security authority; optional customer DB adapter may verify customer-owned MFA state | Supported only when delegated provider exposes the required MFA contract | Supported when customer adapter implements atomic challenge/TOTP/session flow | No session cookie before successful second factor; challenge is short-lived, subject/tenant bound, single-use and replay resistant |
| Logout/session revoke/list: /v1/sessions/current, /v1/sessions, /v1/sessions/revoke-all | Customer session authority | Supported through customer provider | Supported through customer DB adapter | Revocation must be authoritative; do not claim cross-instance guarantees from local memory |
| Password recovery/email verification: /v1/account-recovery/*, /v1/email-verification/* | Customer account-security authority | Supported only if customer provider implements these operations | Supported only if customer DB adapter implements these operations | Generic responses, single-use purpose-bound tokens, hashed token storage at customer authority, rate limits and session revocation after password reset |
| MFA enrollment/disable/recovery: /v1/mfa/* | Customer account-security authority | Supported only if customer provider implements the required semantics | Supported only if customer DB adapter implements the required semantics | TOTP replay prevention, step-up proof, recovery-code single use, challenge expiry and no secrets in DII logs |
| Account deletion: /v1/account-deletion/* | Customer identity lifecycle authority | Supported only if customer provider implements deletion/cancellation lifecycle | Supported only if customer DB adapter implements deletion/cancellation lifecycle | Grace period and cancellation semantics belong to the customer authority; DII must not invent a local durable deletion record |
| Applications: /v1/applications/* | Customer metadata store | Supported through a customer-owned metadata API/provider | Supported through optional customer metadata adapter | Client secrets stored only as hashes; owner/tenant scope; redirect URI and scope validation |
| Organisations/memberships: /v1/organisations/* | Customer metadata store | Supported through a customer-owned metadata API/provider | Supported through optional customer metadata adapter | Tenant/owner scope, atomic owner membership, active identity checks |
| Service identities: organisation service-identity routes | Customer metadata store | Supported through a customer-owned metadata API/provider | Supported through optional customer metadata adapter | Narrow approved scopes, credential hashes, token version/revocation and tenant isolation |
| OAuth/OIDC consent and protocol state: /oauth2/authorize, /oauth2/consent*, /oauth2/* | Customer OAuth/OIDC state provider | Supported through configured customer metadata/OAuth state provider | Supported through optional customer metadata adapter | Authorization codes and pending state are single-use, hashed before storage, tenant/client/redirect bound, atomic under concurrency |
| OAuth/OIDC discovery and JWKS: /.well-known/*, /oauth2/jwks | Protocol metadata and configured signing-key provider | Supported without a DII database | Supported without a DII database | Public key publication only; private signing keys remain in the selected customer-controlled KMS/HSM/remote signer |
| Federation resources/revocation: /v1/federation/*, /oauth2/federation/revoke | Customer metadata/OAuth authority | Supported through configured customer provider | Supported through optional customer metadata adapter | Audience/client/scope allow-list, tenant binding, revocation semantics |
| Authorization decisions/catalogue: /v1/authorization/* | Customer identity and metadata authorities | Supported through configured customer providers | Supported through customer-owned adapters | No cross-tenant trust by default; permissions come from centrally approved catalogue |
| Distributed abuse controls | Configured customer/edge rate-limiter provider | No DII DB required; production limiter must be shared/distributed or approved edge control | May use customer-owned DB adapter if explicitly configured | Process-local limiter is not a multi-instance production guarantee |

The route families above summarize the current Identity Core HTTP server. Dynamic path variants and exact request/response schemas remain defined in the route implementation and API contract tests.

## 3. Optional customer-owned PostgreSQL adapters

The repository includes optional TradeMate reference adapters for:
- customer authentication and session persistence;
- customer metadata and OAuth/OIDC state;
- distributed account-security rate limiting.

These adapters connect only when the customer explicitly configures the corresponding module and its customer-owned connection settings. They use certificate-verified TLS, restricted customer database roles, tenant scoping, hashed secrets/tokens and bounded connection pools.

They are examples of an optional client integration, not a Metadusk-owned DII database. Do not use a TradeMate database, credentials or infrastructure as Metadusk infrastructure. Do not make these adapter modules a default dependency or require their environment variables in database-free mode.

## 4. MTS boundary

MTS is a separate transient verification service. It accepts authenticated, bounded requests, validates and processes evidence transiently, invokes approved provider/parser components, and returns a normalized response or callback. It does not retain customer identity, credential, session, evidence, provider-result or verification-history records.

MTS process-local concurrency/rate controls do not promise fleet-wide quotas or durable idempotency. Customers own durable attempt records, correlation, callback deduplication, retention, deletion, audit, appeals and final business decisions. MTS must not add a database, cache, queue, object store, result store or retry ledger.

## 5. Verification required for any mode change

A change to any endpoint or provider contract must include tests for:
- database-free startup and supported operations without database URLs, database service, migrations or DB connections;
- optional customer DB mode only when explicitly configured;
- missing optional DB configuration does not block database-free mode;
- configured customer authority outage fails closed without local/Metadusk fallback;
- tenant isolation, concurrent redemption, replay, expiry, revocation and recovery semantics for relevant state;
- safe generic failures and no credentials/tokens/evidence in logs or telemetry;
- MTS remains free of database drivers, ORMs and persistence imports.

This matrix is a living document. Update it alongside API routes and provider contracts; do not infer a database requirement merely because an implementation adapter exists.

## 5. Owner-directed standalone first-party state authority — 2026-12-17

The owner has approved in principle a separately operated Metadusk durable identity-state service for the standalone + first-party profile. This is a state-authority exception to the former no-fourth-authority rule; it does not add a fourth customer storage choice.

| Profile | Logical identity authority | Durable identity-state authority | Customer database/MIS requirement | Status |
|---|---|---|---|---|
| Standalone + delegated | Customer identity provider/application | Customer's configured authority for the operations it owns | None required by DII | Existing contract; customer-provider qualification remains profile-specific |
| Standalone + first-party | DII | Separately operated Metadusk identity-state service, called through a narrow authenticated API | No customer DB or MIS | Owner-approved direction; not implemented or qualified |
| Customer DB + first-party | DII | Customer-owned database adapter, subject to its supported contract | Customer DB explicitly selected by customer | Existing customer-owned boundary |
| Customer DB + delegated | Customer identity provider | Customer's configured identity/provider system | Customer DB optional and customer-owned | Existing contract |
| MIS + delegated | Customer identity provider/application | Customer's configured identity authority; MIS stores only approved metadata/protocol state | MIS optional and separately qualified | Not production-qualified |
| MIS + first-party | DII | Separate first-party identity-state authority still requires an explicit decision; MIS is not that authority | MIS optional; no identity authority supplied by MIS | Not selected or qualified; the 2026-12-17 approval for standalone + first-party does not automatically extend to this cell |

For standalone + first-party, the new state service is the sole selected durable authority for DII identity state. It must provide tenant-scoped atomic registration, exact retry recovery, changed-content conflict, duplicate-identity protection, durable lifecycle/revocation, recovery and privacy-minimised audit history. DII must not connect directly to the underlying database.

MAS owns authentication credentials and session/token state. The DII state service must not become a password/verifier, MFA, session, refresh-token or signing-key store. A cross-service MAS enrollment workflow must be separately specified and recoverable; a database transaction cannot span the DII and MAS authorities.

This is an architecture direction only. No AWS product, database, endpoint, schema, account, region, key, IAM, infrastructure or runtime integration is selected or approved. Until implementation and profile-specific conformance evidence exist, standalone + first-party remains unqualified.

