# DII Initial Launch Authority Decision

**Decision date:** 2026-12-13  
**Status:** Owner-approved launch architecture  
**Applies to:** Initial Metadusk Identity (DII) release  
**Supersedes:** Any earlier assumption that Metadusk first-party identity authority is a prerequisite for initial launch

## Decision

The initial DII release will operate in **database-free customer-delegated mode**. Each customer remains the authoritative source for its own identities, credentials, authentication, sessions, MFA/recovery factors and account lifecycle. DII supplies the identity infrastructure, protocol endpoints, policy enforcement and provider integration contracts.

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

Customer providers may be implemented using customer-owned databases, remote identity platforms or customer-controlled services. DII does not require or provision a database. A customer database is optional and remains the customer's responsibility.

## Mandatory security and correctness constraints

1. Every request and provider operation is bound to an authenticated tenant; cross-tenant access is denied by default.
2. Provider contracts are versioned and validated at startup. Unsupported or mismatched versions fail closed.
3. DII does not store customer passwords, password hashes, MFA seeds, recovery codes, customer session records, private signing keys or durable customer metadata.
4. Durable session, revocation, recovery, OAuth/OIDC single-use and metadata guarantees must be provided by the selected authoritative provider. Process-local memory is not a production substitute.
5. Provider outage, signing failure, limiter failure or invalid tenant configuration must fail closed; there is no silent fallback to Metadusk-owned persistence or another unapproved store.
6. Production readiness requires real-provider conformance, restart and multi-instance consistency tests, tenant-isolation tests, failure-mode evidence and independent review.
7. The DII production runtime must have an explicit delegated-only mode. It must reject IDENTITY_AUTHORITY=metadusk, PostgreSQL persistence and accidental loading of first-party account-security services in this launch profile.
8. No customer, provider, email delivery route, signing provider, Cloudflare route or production deployment is activated by this decision alone. Existing production approval and change-control gates remain in force.

## Post-launch scope

The following are deferred and must not block initial DII launch:

- Metadusk first-party identity authority and Metadusk-managed account registration.
- First-party password, recovery, MFA and account-security lifecycle.
- The provider/persistence redesign and conformance qualification needed to support that first-party authority.
- TradeMate customer onboarding and TradeMate-specific customer database/infrastructure integration.

Post-launch work requires a separate implementation plan, security review and release approval. This decision does not pre-approve a Metadusk-owned database or any new persistence technology.

## Launch acceptance checklist

- [ ] Delegated-only production mode is explicit and fail-closed.
- [ ] Customer identity provider passes the real-provider conformance suite, including customer-owned credential, MFA/recovery, session and account-lifecycle flows.
- [ ] Customer metadata/OAuth provider passes atomicity, replay, revocation, restart and multi-instance conformance.
- [ ] Ed25519 signing provider passes signature verification, rotation, outage and key-custody qualification.
- [ ] Distributed rate limiter or approved edge control passes cross-instance and outage tests.
- [ ] Customer-owned authentication/recovery notifications are end-to-end qualified; DII first-party email delivery is not a launch dependency.
- [ ] No database, local durable-state fallback or first-party account-security service is required by the DII production image.
- [ ] Exact release artifact, configuration, independent security assessment, privacy/legal acceptance and operational readiness are approved.
- [ ] Production deployment and any route/provider activation receive their separate explicit authorization.

## Change control

This decision records the owner's launch-scope choice. It does not authorize merging, deployment, secret/IAM changes, paid infrastructure, DNS/Worker/tunnel changes or live identity processing. Any change to the delegated-only launch scope requires a new explicit owner decision.
