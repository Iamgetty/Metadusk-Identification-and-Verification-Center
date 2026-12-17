# DII storage-mode conformance runner inventory

**Status:** inventory only; no storage mode is qualified by this document.
**Contract:** `DII_STORAGE_MODE_CONFORMANCE_VERSION = 1.0.0`
**Related:** [shared storage-mode contract](./DII-SHARED-STORAGE-MODE-CONFORMANCE.md)

## Purpose

The shared evaluator introduced in PR #242 defines six cells (three customer storage modes × two identity-authority profiles) and 18 required capability checks. This inventory connects that target to the granular conformance runners that actually exist in the repository. It deliberately distinguishes an implemented test from a capability that is only described in code, a unit test, or an operational runbook.

## Existing delegated/customer-provider runners

The following runners are present under `apps/identity-core`:

| Runner | Observed report checks / coverage |
|---|---|
| `conformance:identity-provider` | `credential-authentication`, `invalid-credential-rejection`, `session-verification`, `session-tenant-isolation`, `identity-lookup`, `tenant-isolation`, `invalid-session-rejection`, `profile-update-and-restore`, `session-revocation`, `revocation-enforcement` |
| `conformance:account-security` | Password-reset and email-verification tenant binding, expiry, single-use/replay/concurrency, session revocation, MFA enrollment/challenge, recovery-code verifier storage and single-use, TOTP step-up, MFA-disable session revocation |
| `conformance:webauthn` | Registration/assertion options and challenges, tenant/subject binding, cryptographic negative vectors, expiry, single-use/replay, session revocation after disable |
| `conformance:metadata` | Consent round-trip/revocation, OAuth state/nonce, PKCE, pending-consent and authorization-code binding/single-use/expiry/concurrency, token revocation persistence/cascade, tenant isolation; registry checks include app/client, organization membership, service identity and federation lifecycle |
| `conformance:oidc-provider` | OIDC discovery/JWKS health, authorization-code PKCE login, authorization-state replay rejection, issuer/audience/signature/nonce validation, synthetic identity persistence, session verification and revocation |
| `conformance:signing` | Public-only JWKS, sign/verify, tamper/unknown-key/wrong-algorithm rejection, outage fail-closed, malformed-signature rejection, key-rotation overlap |

These scripts are explicit staging/test tools. Several require reserved synthetic tenants, dedicated fixtures, and explicit write/rotation authorization. They must not be run against real customer identities or production systems.

## First-party coverage

First-party account-security implementation and tests exist, including PostgreSQL integration tests and provider contract/loader tests. A separate first-party production qualification script and staging smoke scripts also exist. However, the current tree does not expose one common first-party conformance runner that emits the same normalized check report as the delegated customer-provider runners. First-party coverage must be adapted without treating unit-test presence as a successful run of the shared synthetic matrix.

## Storage-mode coverage status

| Storage mode | Delegated | First-party | Current conclusion |
|---|---|---|---|
| Standalone / no connected DB | No complete shared-matrix runner identified | No complete shared-matrix runner identified | Not qualified |
| Customer-owned DB | Granular customer-provider runners exist; not yet adapted to the shared contract | First-party PostgreSQL implementation/tests exist; not yet adapted to the shared contract | Not qualified |
| Metadusk MIS | No complete DII MIS identity conformance runner identified | No complete DII MIS identity conformance runner identified | Not qualified |

TradeMate is the customer-owned PostgreSQL integration (Choice 2). This inventory does not change that selection and does not authorize customer migrations, database writes, or live identity processing.

## Mapping to the 18 shared capability checks

| Shared check | Existing evidence source | Gap before shared qualification |
|---|---|---|
| `identity.registration` | OIDC synthetic identity persistence; identity-provider identity lookup | A dedicated identity registration/create-and-read conformance check is still needed. |
| `identity.proofing` | Verification platform/provider qualification is separate from identity-core runners | Define and execute an identity-proofing lifecycle check for every storage/authority cell. |
| `identity.authentication` | Identity-provider credential authentication and invalid-credential rejection; OIDC login | Normalize outcomes and ensure every cell exercises its actual authentication path. |
| `identity.lifecycle` | Identity profile update/restore, session revocation, account-security lifecycle checks | Add explicit lifecycle status/disable/delete behavior and verify its downstream effects in every cell. |
| `mfa.enrollment` | Account-security MFA enrollment; WebAuthn registration | Normalize factor types and test enrollment lifecycle in every cell. |
| `mfa.challenge` | Account-security challenge/TOTP step-up; WebAuthn assertion | Normalize successful and negative challenge results. |
| `mfa.recovery` | Recovery-code verifier storage, binding and single-use tests | Ensure recovery semantics and recovery authority are covered for each profile/mode. |
| `sessions.validation` | Identity-provider and OIDC session verification | Normalize session validation, tenant and audience constraints. |
| `sessions.expiry` | Expiry checks exist for reset, challenge, pending consent and authorization codes | An explicit session-expiry test is still required. |
| `sessions.revocation` | Identity-provider revocation, OIDC token/session revocation, MFA-disable revocation | Normalize revocation and peer-instance enforcement. |
| `oauth.oidc.state-and-consent` | Metadata/OIDC state, nonce, PKCE, consent, code replay and token revocation | Consolidate into the shared check and run for each supported OIDC state adapter. |
| `audit.history` | No matching executable audit-history conformance runner identified | Implement synthetic audit append/read, integrity, tenant isolation and retention checks. |
| `privacy.export` | No matching executable privacy-export conformance runner identified | Implement and execute export completeness, authorization and redaction checks. |
| `privacy.deletion` | Account-deletion services and documentation exist | Add an executable deletion conformance runner covering cascade, retention exceptions and post-delete access. |
| `tenant.isolation` | Identity-provider, account-security, metadata and registry tenant-binding/isolation checks | Aggregate the executed checks without weakening per-provider isolation assertions. |
| `abuse.controls` | Distributed rate-limiter conformance runner | Normalize atomic limits, tenant/IP/subject boundaries, restart durability and fail-closed behavior. |
| `signing` | Signing-key provider conformance runner | Run against the actual signer configured for each cell; synthetic local signing alone is not provider qualification. |
| `signing.key-rotation` | Signing-key rotation overlap check | Run with separately authorized non-production rotation and verify old/new token validation. |

## Required integration rules

1. The adapter must consume reports emitted by the actual runner processes; it must not construct success results from configuration flags, hand-authored booleans, or the existence of source files.
2. Every source report must identify its runner contract version, run ID, selected storage mode and authority profile. Reports must be tied to one isolated synthetic tenant and a single test execution.
3. A missing source runner or missing capability mapping is a failed/incomplete check, never an inferred pass.
4. Keep report contents redacted. Do not aggregate credentials, tokens, tenant identifiers, raw provider errors or personal data into the shared report.
5. The shared evaluator remains a completeness/parity evaluator only. Its `productionQualified` output remains false; independent provenance, security review and operational acceptance remain separate gates.
6. Execute one mode/authority cell at a time in isolated staging/test environments. Do not claim parity until all six cells have actually executed the same required checks.
7. Do not add a DII-owned database, process-local durable-state substitute, cache, KV, object store or MIS dependency to make standalone appear qualified. Standalone must be independently designed and qualified with no connected database.

## Next implementation order

1. Define a versioned runner-report envelope and explicit source-check mapping, preserving each granular runner's own check IDs.
2. Add the missing registration, proofing, session-expiry, audit/history, privacy-export and privacy-deletion executable checks.
3. Add a first-party normalized runner over its existing provider contracts and PostgreSQL integration fixture.
4. Adapt customer-owned delegated and first-party runs to the shared envelope; qualify TradeMate only against its customer-owned PostgreSQL adapter and read-only schema verification.
5. Build standalone and MIS adapters and their synthetic test fixtures only when their actual persistence and lifecycle designs are ready.
6. Execute the complete 3 × 2 matrix and retain exact-head CI/run provenance. Keep all PRs draft until reviewed and explicitly approved.



## Runner evidence normalizer — implementation started

Added `apps/identity-core/src/storage-mode-runner-evidence.mjs` and focused tests.

- Accepts only the known runner IDs and their explicitly enumerated check IDs.
- Requires a UUID run ID, a boolean runner result and boolean per-check results.
- Maps only observed source checks to the shared 18 capability IDs. Missing runner/check output remains incomplete; capabilities with no executable mapping are labelled `no-runner-mapping`.
- Emits only source runner IDs/run IDs and aggregate statuses; arbitrary report fields, tenant IDs, credentials, provider details and check details are not copied.
- Labels positive observations `observed-pass-unverified`; explicitly sets `evidenceAuthenticated: false` and `productionQualified: false`.
- This is not an execution orchestrator and does not authenticate report provenance. A caller must preserve the raw output from the actual runner process; a manually constructed JSON object is not trusted evidence. Do not use this normalizer as a production gate.
- Dedicated test command: `npm run conformance:storage-mode-evidence`.

The initial mapping deliberately leaves registration, proofing, identity lifecycle, session expiry, audit/history, privacy export and privacy deletion without executable sources. It also does not normalize the interactive OIDC browser runner, whose current output lacks the common run-ID/check-object envelope. These are explicit gaps, not inferred passes.


## OIDC runner output standardization

The active package command `conformance:oidc-provider` invokes `run-oidc-authorization-code-conformance.mjs`. Its successful output now includes a generated UUID `runId`, runner contract version `1.0.0`, a top-level `passed` value and per-check objects. The output no longer includes the synthetic tenant ID, and failure output no longer echoes raw exception text. The evidence normalizer recognizes this runner for OAuth/OIDC state, session validation and revocation coverage. It remains an interactive staging/test flow and requires the explicit synthetic-run authorization flags.


## Delegated registration authority check

The customer identity-provider conformance runner now calls the delegated adapter's registration method with synthetic-only data and requires the explicit `IDENTITY_REGISTRATION_DELEGATED` / HTTP 409 response. This verifies that DII does not create shadow customer accounts in delegated mode. It does not qualify first-party registration and is deliberately not mapped as a generic `identity.registration` pass; first-party registration needs its own positive registration test and the shared evidence mapping must remain authority-aware.


## Portable first-party runner extension (2026-12-15)

The process-backed matrix now has an additional `portable-identity` runner for the `standalone.first-party` cell only. It executes `scripts/run-portable-identity-authority-conformance.mjs` in a separate Node process and requires an absolute, protected fixture module plus the live HTTPS authority endpoint/token in that cell's protected environment file.

The runner exercises real external authority calls for portable credential issuance, proofing subject binding, holder presentation, revocation/session invalidation, recovery/key rotation, privacy export/deletion, expired OIDC session rejection and audit receipt creation. It is not a synthetic in-memory authority test. Its fixture module must provide real signing, proofing and WebAuthn assertion verifiers suitable for the isolated staging tenant.

The normalizer now receives the cell's storage mode and authority profile. It maps the portable runner's observations only to standalone/first-party capabilities. Delegated registration maps only to the delegated identity-provider runner. Portable evidence is not reused to make customer-owned or MIS cells pass.

Still unmapped and therefore always incomplete: audit history/append-only verification, delegated proofing, sessions expiry outside standalone first-party, and first-party registration/proofing/lifecycle for customer-owned and MIS cells. The runner does not claim independent evidence authentication or production qualification.

## Correction after source-to-runner wiring audit — 2026-12-17

The earlier “Portable first-party runner extension” note describes intended coverage, but it overstates the executable integration on the audited `main` revision (`650fa670f26e2f065ceb63c6236a8bba7fd32e13`):

- `run-portable-identity-authority-conformance.mjs` exists and executes a standalone first-party portable-credential workflow.
- It is not registered in `storage-mode-process-runners.mjs`, `storage-mode-cell-runner.mjs`, or the shared evidence normalizer. The six-cell matrix CLI therefore does not execute or consume its report.
- Its current checks do not establish MAS v0.1 `registrationRequestRef` exact-retry recovery, changed-content conflict, concurrent reservation, restart recovery or cross-instance atomicity.
- The delegated `identity-registration-delegation` observation proves DII rejects shadow registration. It does not prove the customer-side registration API creates and reads back a synthetic identity. It must not be treated as full end-to-end registration parity.
- The shared `identity.registration` check remains incomplete for first-party authority, and delegated coverage remains only a negative ownership-boundary check until the customer's registration path is exercised.

See [DII–MAS registration authority readiness audit](DII-MAS-REGISTRATION-AUTHORITY-READINESS-AUDIT.md) for the six-profile disposition and closure sequence. No storage mode is qualified by this correction.

## Architecture correction — portable authority and state-authority Worker remain excluded

The later merged DII PR #272 (`8d884c74bbcbbaf47e313f6b7d72bade30a59d2a`) supersedes the older Metadusk-operated state-authority ADR (`7412fd3b6b4d02b5419f1fd3bf9d1b641977f82d`). The controlling decision prohibits a fourth mandatory state authority and specifically excludes DII-managed Durable Object/SQLite, KV, R2 and equivalent hidden persistence from standalone.

Accordingly:
- The portable identity-authority runner remains unregistered and must not be treated as standalone/first-party evidence.
- The `metadusk-dii-state-authority` Worker source/configuration is a retained historical artifact, not an approved standalone runtime dependency.
- No Worker, Durable Object namespace, AWS witness, or alternate state service may be wired into the six-cell runner under the superseded ADR.
- The standalone first-party cell remains incomplete until the owner-approved separately operated Metadusk identity-state service is implemented and qualified. The 2026-12-17 owner decision is the scoped exception to the former no-fourth-authority boundary; the historical Worker/DO/AWS-witness proposal remains excluded.

See [the registration authority readiness audit](DII-MAS-REGISTRATION-AUTHORITY-READINESS-AUDIT.md), section 8, for the source-history and decision-precedence record.

## Owner-directed standalone first-party authority update — 2026-12-17

The owner has approved in principle a separately operated Metadusk durable identity-state service for standalone + first-party identity. The DII process remains database-free; the new service is a remote, authenticated state API and does not add a customer storage choice.

The standalone/first-party runner remains unmapped and unqualified until a real implementation exists. Its future evidence must exercise the actual service API and prove, at minimum:
- tenant isolation enforced at both service/API and durable storage boundaries;
- concurrent tenant-scoped registrationRequestRef reservation with exactly one winner;
- exact same-content retry returns the same principal/subject references after process restart and across service instances;
- changed-content reuse returns conflict without revealing an existing identity reference;
- duplicate-identity protection without account enumeration;
- atomic identity + registration-reference + identity-audit commit;
- lifecycle, immediate revocation, recovery, privacy export/deletion and retention semantics;
- backup/restore and disaster-recovery recovery of registration and lifecycle state;
- authority outage fails closed with no memory, MIS, customer DB or alternate-store fallback.

The test runner must identify the actual authority contract version, service build, selected test environment, synthetic tenant/run ID and evidence provenance. Configuration flags or declared provider guarantees are not evidence. The MAS credential repository and cross-service enrollment recovery are separate dependencies and must be tested independently; this service cannot make the DII and MAS stores one atomic transaction.

The former no-fourth-authority mapping is amended only for this approved profile. No runtime, runner mapping or six-profile result is changed by this documentation update. The six-profile gate remains closed.



## First-party state-service conformance criteria — 2026-12-17

See [DII standalone first-party identity-state service conformance specification](DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-CONFORMANCE-SPECIFICATION.md) for the proposed acceptance criteria that a future standalone/first-party runner must execute against the real state service and selected database.

This is a specification only. No runner, adapter, process registry, shared-matrix mapping or executable test was added. The standalone/first-party cell remains unmapped and unqualified. In particular, the runner must prove tenant isolation, real database atomicity, concurrent exact retries, changed-content conflict, cross-instance/restart recovery, lifecycle/revocation, audit integrity, privacy workflows, outage fail-closed behavior and backup/restore. A green CI workflow, mock, memory adapter, or the presence of a test file cannot substitute for that evidence.

The conformance specification does not change the six-profile gate and does not extend the owner-approved state-service scope to MIS + first-party. The proposed DII–MAS pending/active saga remains outside v0.1 and requires a separate versioned protocol decision.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. DII Identity Core remains database-free and accesses the state service only through a private IAM-authenticated API Gateway + Lambda + RDS Data API boundary. See [the selected Aurora state-authority ADR](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This product/region selection does not finalize DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment-intent persistence or privacy/recovery contracts. It does not qualify production use or extend the service to MIS + first-party.