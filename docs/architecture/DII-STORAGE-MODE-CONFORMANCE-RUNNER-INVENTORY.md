# DII storage-mode conformance runner inventory

> **CURRENT MATRIX — 2026-12-24.** The governing matrix is eight profiles: four technical storage/state arrangements (standalone, customer-owned database, MIS, and optional DII State Authority) × two identity-authority models. Earlier six-profile / three-arrangement material in this inventory is historical and superseded. The runner gaps below remain real; the expanded matrix does not qualify any profile.


**Status:** inventory only; no storage mode is qualified by this document.
**Contract:** `DII_STORAGE_MODE_CONFORMANCE_VERSION = 1.0.0`
**Related:** [shared storage-mode contract](./DII-SHARED-STORAGE-MODE-CONFORMANCE.md)

## Purpose

The current shared evaluator defines eight cells (four technical storage/state arrangements × two identity-authority profiles) and 18 required capability checks. The earlier six-cell description is superseded. This inventory connects that target to the granular conformance runners that actually exist in the repository. It deliberately distinguishes an implemented test from a capability that is only described in code, a unit test, or an operational runbook.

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
| DII State Authority (explicit opt-in) | No complete shared-matrix runner identified | Portable identity runner is mapped only to this profile; full profile remains incomplete | Not qualified |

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
6. Execute one mode/authority cell at a time in isolated staging/test environments. Do not claim parity until all eight cells have actually executed the same required checks.
7. Do not add a DII-owned database, process-local durable-state substitute, cache, KV, object store or MIS dependency to make standalone appear qualified. Standalone must be independently designed and qualified with no connected database.

## Next implementation order

1. Define a versioned runner-report envelope and explicit source-check mapping, preserving each granular runner's own check IDs.
2. Add the missing registration, proofing, session-expiry, audit/history, privacy-export and privacy-deletion executable checks.
3. Add a first-party normalized runner over its existing provider contracts and PostgreSQL integration fixture.
4. Adapt customer-owned delegated and first-party runs to the shared envelope; qualify TradeMate only against its customer-owned PostgreSQL adapter and read-only schema verification.
5. Build standalone and MIS adapters and their synthetic test fixtures only when their actual persistence and lifecycle designs are ready.
6. Execute the complete 4 × 2 matrix and retain exact-head CI/run provenance. Keep all PRs draft until reviewed and explicitly approved.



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

The process-backed matrix has an additional `portable-identity` runner for the `dii-state-authority:first-party` cell only. It is not a standalone runner and does not establish `standalone:first-party` qualification. It executes `scripts/run-portable-identity-authority-conformance.mjs` in a separate Node process and requires an absolute, protected fixture module plus the live HTTPS authority endpoint/token in that cell's protected environment file.

The runner exercises real external authority calls for portable credential issuance, proofing subject binding, holder presentation, revocation/session invalidation, recovery/key rotation, privacy export/deletion, expired OIDC session rejection and audit receipt creation. It is not a synthetic in-memory authority test. Its fixture module must provide real signing, proofing and WebAuthn assertion verifiers suitable for the isolated staging tenant.

The normalizer now receives the cell's storage mode and authority profile. It maps the portable runner's observations only to DII State Authority/first-party capabilities. Delegated registration maps only to the delegated identity-provider runner. Portable evidence is not reused to make standalone, customer-owned or MIS cells pass.

Still unmapped and therefore always incomplete: audit history/append-only verification, delegated proofing, sessions expiry outside DII State Authority first-party, and first-party registration/proofing/lifecycle for customer-owned and MIS cells. The runner does not claim independent evidence authentication or production qualification.


## Phased qualification execution entry point (2026-12-18)

The project owner has approved phased release sequencing, subject to governance amendment review. The full eight-profile launch and parity requirements remain unchanged.

A single-profile execution command is now available:

- From apps/identity-core: `npm run conformance:storage-mode-profile`
- Required selectors: `DII_CONFORMANCE_STORAGE_MODE` and `DII_CONFORMANCE_IDENTITY_AUTHORITY`.
- Required guard: `NODE_ENV=staging` or `test`, plus `DII_CONFORMANCE_EXECUTION_APPROVED=true`.
- Required protected configuration: `DII_CONFORMANCE_CELL_ENV_FILE`, an absolute file containing the per-cell synthetic provider environment, owned by the executing user and mode 0400 or 0600.
- Each cell still invokes the real seven configured runner processes. Each runner requires its own reserved synthetic tenant and any operation-specific write/signing/rotation authorization.
- The command reports exactly one selected profile and all 18 shared checks. Missing runner mappings remain incomplete. It does not borrow evidence from another profile, evaluate eight-profile parity, authenticate evidence provenance, or set productionQualified true.

The command is an execution aid, not a qualification result. Do not run it against production, real customer identities, production signing keys, or production provider endpoints. No production profile is declared ready by adding this command.



## 2026-12-22 — authoritative eight-profile reconciliation

This addendum supersedes the earlier six-cell / three-storage-mode descriptions above. The owner-approved matrix is four storage/state arrangements (standalone, customer-owned database, Metadusk MIS, and optional DII State Authority) × two identity-authority models (first-party and delegated): **eight profiles × 18 checks = 144 profile/check combinations**. DII State Authority is optional, not a universal dependency.

The current implementation adds process-backed audit-history, privacy-export and privacy-deletion runner paths, plus explicit expired-session evidence from the customer identity provider. These mappings remain coverage plumbing: real provider execution and independent evidence provenance are still required. The normalized results remain unauthenticated and non-production-qualified. First-party registration, proofing and lifecycle gaps remain unresolved. No profile is qualified by this inventory.

See [DII Eight-Profile Conformance Gap Register](../launch/DII-EIGHT-PROFILE-CONFORMANCE-GAP-REGISTER.md) for the current matrix, runner contracts and qualification boundaries. The customer-owned database profile still requires customer-supplied endpoint and CA/trust evidence. Strict incremental infrastructure cost remains USD 0.00; unknown billing is not zero. MTS remains independent.


## 2026-12-25 — process-runner invocation envelope

The process-backed runner adapter now wraps each parsed child-process report in envelope version `1.0.0`. The envelope binds the report to the runner ID, selected storage mode, identity-authority profile, cell-run UUID and source report run UUID. The cell orchestrator rejects mismatched runner/profile/cell metadata before passing source checks to the normalizer.

The process boundary copies only the source run ID, aggregate pass state and check IDs/pass booleans into the returned envelope. Arbitrary report fields, tenant identifiers, credentials and per-check detail strings are not propagated into the cell result. The cell's source-run summary retains the non-secret invocation metadata needed to correlate the executed runner with its profile.

This is invocation binding and output minimization, **not cryptographic provenance**. The envelope is constructed by the local process adapter and does not authenticate the child binary, CI workflow, provider, environment file or report origin. `evidenceAuthenticated` and `productionQualified` remain false; all real-provider and independent-assurance requirements remain unchanged.
