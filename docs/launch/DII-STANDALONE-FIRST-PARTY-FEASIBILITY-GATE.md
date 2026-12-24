# DII Standalone + First-Party Authority Feasibility Gate

Status: blocking architecture decision; no implementation or qualification claim  
Matrix: eight profiles (four technical storage/state arrangements × two identity-authority models)  
Applies to launch profile: `standalone:first-party`

## Decision required

The current launch matrix contains eight profiles: four technical storage/state arrangements (standalone, customer-owned database, MIS, and explicitly opt-in DII State Authority) crossed with first-party and delegated identity authority. The State Authority arrangement is separate from standalone; it is not a hidden standalone dependency or fallback. This feasibility gate applies specifically to `standalone:first-party`.

The first-party identity service currently creates identity records, stores password verifiers in its repository, changes identity status and relies on lifecycle callbacks to revoke sessions/tokens. The current local repository implementation is explicitly process-memory-only. The production first-party path can use a customer-owned PostgreSQL connection, but that is not the standalone storage mode.

The standalone launch constraint prohibits DII-owned durable database, hidden KV/DO SQLite/R2, process-local durable substitutes and reliance on the separately selected DII State Authority. The existence of that separately qualified fourth arrangement does not resolve standalone's no-connected-database state problem. These constraints create a material unresolved question:

**Where does a standalone, first-party DII deployment durably maintain identity records, lifecycle state, proofing decisions/evidence references, audit history, privacy requests and revocation state across process restart and multiple instances?**

No existing runner or CI fixture can answer this. Mapping synthetic reports to the missing checks would conceal the architecture gap rather than qualify the profile.

## Required properties before implementation

Any proposed design for `standalone:first-party` must demonstrate all of the following:

1. DII remains the identity authority: it creates and controls immutable subject references, identity status, proofing decisions and authorization policy.
2. Identity state survives process restart and supports multiple runtime instances, or the architecture explicitly proves why a given state category is safely stateless.
3. Revocation, suspension, deletion and authorization changes become effective within a documented bound.
4. Audit history and privacy workflows remain enforceable without relying on a process-local map or an unapproved external authority.
5. No password verifier, passkey, MFA factor, session, refresh token or token-signing authority is moved into MIS. Authentication remains MAS-owned.
6. No hidden persistent service is introduced under another name.
7. Data residency, backup/restore, RPO/RTO, availability, tenant isolation and operational ownership are specified and tested.
8. The resulting design remains independently deployable and does not require TradeMate or MTS.

## Options to evaluate — none selected

- **Reclassify the profile:** do not claim first-party standalone as a launch profile. This changes the owner-approved eight-profile launch scope and requires explicit approval.
- **Customer-supplied identity-state adapter:** technically durable but no longer a no-storage standalone profile; it overlaps the customer-owned storage mode and requires a precise distinction.
- **Stateless, client-held identity artifacts:** requires a rigorous design for revocation, lifecycle changes, proofing, audit and privacy. Signed artifacts alone do not provide mutable identity authority or revocation.
- **A separately approved external identity-state authority:** any additional authority beyond the separately approved DII State Authority arrangement still requires an explicit architecture decision. DII State Authority itself cannot be relabelled as standalone.

Do not implement any option without an explicit architecture decision. In particular, do not use a Cloudflare Durable Object, KV namespace, R2 bucket, DII-managed database, process-local persistence, or the MIS secret-provider surface to silently satisfy this profile.

## Qualification gate

Until an option is explicitly selected and implemented:

- `standalone:first-party` remains unqualified.
- Its stateful identity registration, proofing, lifecycle, audit, privacy and revocation checks remain blocked.
- The eight-profile gate must remain fail-closed.
- No release note, dashboard, CI badge or operator report may describe DII as launch-qualified.

A passing unit test of the in-memory `IdentityService` or `InMemoryIdentityRepository` is not evidence of durable standalone identity authority.
