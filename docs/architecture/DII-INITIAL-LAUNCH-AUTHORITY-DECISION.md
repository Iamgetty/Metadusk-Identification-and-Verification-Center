# DII Initial Launch Authority Decision

**Decision date:** 2026-12-13  
**Status:** Owner-approved launch architecture  
**Applies to:** Initial Metadusk Identity (DII) release  
**Supersedes:** Any earlier assumption that Metadusk first-party identity authority is a prerequisite for initial launch

## Decision

The initial DII release will operate as a **database-free identity infrastructure service**. A DII deployment must work correctly without a database. Customers may choose to connect and operate their own database/provider for their identity and metadata needs, or use DII without connecting a database. After MIS launches, customers may also choose the DII + MIS combination, with MIS supplying optional database infrastructure. None of these choices makes a database a prerequisite for DII's core operation.

Each customer remains the authoritative source for its own identities, credentials, authentication, sessions, MFA/recovery factors and account lifecycle in the delegated launch profile. DII supplies identity infrastructure, protocol endpoints, policy enforcement and provider integration contracts. Optional customer persistence is customer-controlled and must be explicitly configured; it must never become an implicit DII dependency.

The **Metadusk first-party identity authority is post-launch**. First-party account registration, Metadusk-managed credentials, account recovery and account-security authority are excluded from initial launch acceptance and must remain gated.

## Initial launch responsibilities

| Capability | Initial launch authority |
|---|---|
| Identity registration and account lifecycle | Customer identity provider |
| Credential verification and MFA | Customer identity provider |
| Session issuance, validation, expiry and revocation | Customer identity provider |
| Password reset, email verification and recovery | Customer identity provider |
| Durable customer/application/organisation metadata | Customer metadata provider |
| OAuth/OIDC authorization state, consent, code redemption and revocation | Customer metadata/OAuth state provider |
| Token signing and public-key publication | Approved Ed25519 signing provider; private keys remain non-exportable |
| Abuse/rate controls | Shared distributed limiter or explicitly approved edge control |
| Verification processing | MTS, separately governed; execution remains disabled until separately accepted |

Customer providers may be implemented using customer-owned databases, remote identity platforms or customer-controlled services. The supported product choices are:

1. **DII without a database:** the customer uses DII's database-free delegated architecture and its own identity authority/provider; no database connection is required by DII.
2. **DII + customer's own database:** the customer independently connects its chosen database/provider through an explicitly supported adapter or integration contract. The customer owns its database, operations, backup and data governance.
3. **DII + MIS (post-MIS launch):** the customer optionally uses Metadusk Infrastructure Services (MIS) as its database/infrastructure layer. MIS is an optional companion, not a DII prerequisite.

DII must remain functional in option 1. Option 2 must not force every customer onto the same database product. Option 3 cannot be advertised as available until MIS has launched and its integration has been separately qualified.

## Mandatory security and correctness constraints

1. Every request and provider operation is bound to an authenticated tenant; cross-tenant access is denied by default.
2. Provider contracts are versioned and validated at startup. Unsupported or mismatched versions fail closed.
3. DII does not store customer passwords, password hashes, MFA seeds, recovery codes, customer session records, private signing keys or durable customer metadata.
4. Durable session, revocation, recovery, OAuth/OIDC single-use and metadata guarantees must be provided by the selected authoritative provider. Process-local memory is not a production substitute.
5. Provider outage, signing failure, limiter failure or invalid tenant configuration must fail closed; there is no silent fallback to Metadusk-owned persistence or another unapproved store.
6. Production readiness requires real-provider conformance, restart and multi-instance consistency tests, tenant-isolation tests, failure-mode evidence and independent review.
7. The DII production runtime must have an explicit delegated-only mode and must not require a DII-owned database. Optional customer persistence must be opt-in, tenant-isolated and supplied through an approved provider contract; no database may be silently provisioned or assumed. First-party Metadusk identity authority and account-security services remain excluded from initial launch.
8. No customer, provider, email delivery route, signing provider, Cloudflare route or production deployment is activated by this decision alone. Existing production approval and change-control gates remain in force.

## Post-launch scope

The following are deferred and must not block initial DII launch:

- Metadusk first-party identity authority and Metadusk-managed account registration.
- First-party password, recovery, MFA and account-security lifecycle.
- The provider/persistence redesign and conformance qualification needed to support that first-party authority.
- TradeMate integration with DII, including TradeMate onboarding, authentication/identity integration, customer database connectivity and any TradeMate-specific provider or infrastructure adapters. This is strictly post-launch work and must not appear as a dependency, acceptance criterion, adapter requirement or scope item in the initial DII launch.
- MIS integration with DII, which becomes an optional customer database/infrastructure choice only after MIS itself has launched and the integration has been qualified.

Post-launch work requires a separate implementation plan, security review and release approval. This decision does not pre-approve a Metadusk-owned database or any new persistence technology.

## Relationship to MTS and MIS

MTS is a separate service with a database-free, headless and stateless architecture. MTS does not require a database for its core operation and must not be coupled to DII persistence. A future MTS + MIS option may be considered after MIS launch and separate qualification. MTS integration with TradeMate is also post-launch work; TradeMate must remain outside MTS launch scope and acceptance criteria.

DII and MTS remain independently deployable products. Neither depends on TradeMate, and neither should acquire TradeMate-specific code, credentials, configuration, adapters or infrastructure as part of its initial launch. Any future TradeMate integration is a separate post-launch project with its own design, security review and approval.

## Launch acceptance checklist

- [ ] Delegated-only production mode is explicit and fail-closed.
- [ ] Customer identity provider passes the real-provider conformance suite, including customer-owned credential, MFA/recovery, session and account-lifecycle flows.
- [ ] Customer metadata/OAuth provider passes atomicity, replay, revocation, restart and multi-instance conformance.
- [ ] Ed25519 signing provider passes signature verification, rotation, outage and key-custody qualification.
- [ ] Distributed rate limiter or approved edge control passes cross-instance and outage tests.
- [ ] Customer-owned authentication/recovery notifications are end-to-end qualified; DII first-party email delivery is not a launch dependency.
- [ ] DII starts and operates correctly with no database configured; customer-owned persistence is optional and explicitly configured.
- [ ] No local durable-state fallback or first-party account-security service is implicitly required by the DII production image.
- [ ] Exact release artifact, configuration, independent security assessment, privacy/legal acceptance and operational readiness are approved.
- [ ] Production deployment and any route/provider activation receive their separate explicit authorization.

## Change control

This decision records the owner's launch-scope choice. It does not authorize merging, deployment, secret/IAM changes, paid infrastructure, DNS/Worker/tunnel changes or live identity processing. Any change to the delegated-only launch scope requires a new explicit owner decision.
