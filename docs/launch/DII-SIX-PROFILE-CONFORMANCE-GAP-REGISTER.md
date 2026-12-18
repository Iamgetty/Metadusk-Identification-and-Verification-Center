# DII Six-Profile Conformance Gap Register

Status: implementation work register; not qualification evidence  
Baseline: six launch profiles × 18 required conformance checks  
Decision: fail closed; no synthetic or manually authored evidence may satisfy a runner requirement.

## Purpose

This register translates the current `storage-mode-runner-evidence.mjs` mapping into concrete implementation work. A runner mapping is only coverage plumbing: it does not authenticate evidence or qualify a profile. A check is complete only when the relevant runner executes against the actual provider for that profile and produces independently reviewable evidence.

## Current coverage gaps

The current evidence normalizer explicitly returns `no-runner-mapping` for the following checks:

| Required check | Current gap | Required implementation evidence |
|---|---|---|
| `identity.registration` | Delegated authority has a delegation runner mapping; first-party authority has no corresponding mapping. | Exercise first-party subject creation and delegated subject resolution separately; prove tenant binding, duplicate handling and immutable subject reference. |
| `identity.proofing` | No runner mapping. | Exercise proofing submission, evidence references, decision transitions, reviewer/issuer attribution, rejection and re-verification; never place raw identity documents in CI output. |
| `identity.lifecycle` | No runner mapping. | Exercise active, suspended, revoked and reactivated subject states; verify stale sessions/tokens and authorization decisions fail closed after lifecycle changes. |
| `sessions.expiry` | Delegated customer-provider runner now creates an already-expired synthetic session through the provider and verifies DII rejects it. This is one source mapping only; it is not first-party/MAS session qualification or six-profile evidence. | Execute the same expiry assertions against the actual session authority in every storage/authority profile; prove expired sessions and refresh families cannot be reused. |
| `audit.history` | A provider-neutral test-only audit runner and evidence mapping now exist; no actual provider/profile execution has been supplied or independently authenticated. | Execute against each real profile provider. The runner requires isolated fixture creation, actor/subject linkage, cross-tenant denial, append-only mutation rejection, a deliberate fixture tamper probe detected by integrity verification, sensitive-field redaction, and fixture cleanup. This is coverage plumbing, not qualification evidence. |
| `privacy.export` | No runner mapping. | Export a synthetic subject's eligible identity data and evidence references; verify tenant/subject scope, completeness and exclusion of secrets or unrelated tenants. |
| `privacy.deletion` | A provider-neutral test-only runner and evidence mapping now exist. No actual provider/profile execution or independently authenticated evidence has been supplied. | Execute against each real profile provider. The runner requires synthetic fixture creation, request and finalization, non-authenticating subject state, dependent-record resolution, credential retirement, append-only audit integrity, legal-hold blocking, backup tombstone propagation, restore replay/idempotency, fail-closed authentication gating and cleanup. This is coverage plumbing only; it does not implement a finalization worker, define retention policy or authorize destructive production execution. |

## Newly confirmed identity-boundary blocker

Source inspection on this branch found that the missing first-party registration runner is not the immediate problem: the current DII registration implementation still owns password credential material.

Observed source behavior:

- `apps/identity-core/src/http-server.mjs` accepts `POST /v1/identities` and passes the request body directly to `identityService.register()`.
- `apps/identity-core/src/identity-service.mjs` requires a password, hashes it locally with `hashPassword()`, and passes `passwordHash` to the identity repository.
- `apps/identity-core/src/identity-repository.mjs` stores `passwordHash` in the identity record.
- The current customer identity-provider conformance runner's `identity-registration-delegation` check proves that delegated registration is rejected by DII. It is not a first-party registration test and cannot be reused to qualify first-party identity creation.

This conflicts with the approved DII–MAS ownership boundary: MAS must own password verifiers and credential enrollment/authentication; DII must own identity subject creation and identity lifecycle, without receiving or storing password verifiers.

### Required correction before first-party registration conformance

1. Define the DII registration hand-off in the versioned DII–MAS contract: MAS authenticates/enrolls credentials and resolves or requests a DII subject; DII creates/returns only identity authority state and a stable non-secret subject reference.
2. Remove password input, password hashing and password-verifier persistence from DII identity registration and repository contracts.
3. Ensure DII does not accept an untrusted caller-supplied subject reference as proof of authentication. The MAS-to-DII call needs the approved authenticated service identity and integrity-bound request contract.
4. Keep delegated registration behavior distinct: DII must not create shadow accounts for customer-owned identity providers.
5. Add first-party runner coverage only after the new contract and implementation exist. The runner must test subject creation, tenant binding, duplicate handling, stable subject reference, idempotency/retry behavior, and rejection of unauthenticated or forged MAS requests.
6. Add negative tests proving that no password, password hash, passkey, MFA factor, or session credential enters DII identity records, metadata storage, logs or conformance reports.

Until corrected, `identity.registration` is blocked for first-party authority across the relevant storage profiles. Do not map the delegated registration rejection check to first-party evidence and do not mark registration as passed.

## Profile execution requirements

Every required check must be exercised in all six profiles:

- `standalone:first-party`
- `standalone:delegated`
- `customer-owned:first-party`
- `customer-owned:delegated`
- `metadusk-mis:first-party`
- `metadusk-mis:delegated`

A check must not be marked complete merely because a different storage mode or identity-authority implementation passed. Profile-specific provider configuration, tenant isolation, failure behavior and cleanup must be tested.

## Architecture constraints for the missing work

1. **Standalone remains zero-DII-database.** Do not introduce DII-owned SQL, KV, Durable Object SQLite, R2, process-local durable state, or another external state authority to make the standalone checks pass.
2. **Customer-owned storage is customer supplied.** DII may connect through the approved provider contract; it must not provision or operate the customer's database.
3. **MIS remains storage-only.** MIS may store approved non-secret identity metadata and protocol state. It must not own password verifiers, passkeys, MFA factors, application/service secrets, authentication sessions or token-signing authority.
4. **MAS owns authentication.** DII conformance must validate the MAS integration boundary; it must not restore DII-local credential or token ownership.
5. **No evidence fabrication.** Do not add a runner mapping until a real runner exists and its output contract is tested. Do not create passing fixtures for missing production capabilities.
6. **Fail closed.** Provider outage, stale state, ambiguous identity, failed deletion acknowledgement or missing audit evidence must not be converted into a pass.

## Implementation sequence

1. Correct the DII–MAS registration boundary: remove DII-local password hashing/verifier persistence before first-party registration conformance.
2. Implement first-party identity registration coverage and proofing/lifecycle runners against the approved identity authority interfaces.
3. Extend session-expiry coverage to the actual MAS/session authority for all six profiles; the delegated provider check alone is insufficient.
4. Execute the provider-neutral audit-history, privacy-export and privacy-deletion runners against each real profile provider without exposing raw identity evidence in logs. Existing signed Merkle checkpoint witnessing is not, by itself, an audit-history export/read conformance run; existing deletion scheduling is not proof of completed deletion. The deletion runner is a test contract only; it does not resolve the documented legal, audit-FK, dependency, retention or restore design blockers.
5. Execute each runner independently for all six profiles with isolated synthetic tenants and explicit cleanup.
6. Only then extend the evidence normalizer mappings and add negative tests for missing, duplicate, stale and cross-profile evidence.
7. Obtain independent review of evidence provenance and security properties. CI success alone is not production qualification.

## Qualification status

This register is not evidence that any of the gaps have been implemented. The six-profile launch gate remains unqualified until all 108 profile/check combinations (6 profiles × 18 checks) have real passing execution evidence, evidence provenance has been verified, and the separate production/security gates pass.


## Privacy deletion runner boundary

The test-only runner at `apps/identity-core/src/customer-privacy-deletion-conformance.mjs` requires the provider to execute lifecycle operations only inside an explicitly authorized synthetic tenant. It checks completed finalization, dependent-record resolution, credential retirement, preservation of append-only audit integrity, legal-hold enforcement, backup tombstone presence, restore replay and fail-closed behavior. It does not supply a deletion implementation or infer a lawful retention policy.

The existing deletion design remains report-only. The audit actor FK/append-only trigger conflict, non-owner memberships, unresolved retention decisions, legal-hold governance, and unimplemented production backup/restore replay remain blockers. A passing synthetic runner output would be `observed-pass-unverified` only, never authenticated or production-qualified evidence.
