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
| `sessions.expiry` | No runner mapping. | Exercise actual expiry using controlled test time or short-lived test policy; prove expired sessions and refresh families cannot be reused. |
| `audit.history` | No runner mapping. | Verify append-only security/identity event history, tenant isolation, actor/subject linkage, tamper detection and redaction of credentials and identity evidence. |
| `privacy.export` | No runner mapping. | Export a synthetic subject's eligible identity data and evidence references; verify tenant/subject scope, completeness and exclusion of secrets or unrelated tenants. |
| `privacy.deletion` | No runner mapping. | Exercise deletion/cancellation lifecycle, retention exceptions and downstream deletion acknowledgements; prove required audit records remain appropriately minimized. |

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

1. Implement first-party identity registration coverage and proofing/lifecycle runners against the current DII identity authority interfaces.
2. Implement session expiry coverage against the actual session authority (MAS where authentication/session ownership applies).
3. Implement audit-history and privacy export/deletion contracts and runners without exposing raw identity evidence in logs.
4. Execute each runner independently for all six profiles with isolated synthetic tenants and explicit cleanup.
5. Only then extend the evidence normalizer mappings and add negative tests for missing, duplicate, stale and cross-profile evidence.
6. Obtain independent review of evidence provenance and security properties. CI success alone is not production qualification.

## Qualification status

This register is not evidence that any of the gaps have been implemented. The six-profile launch gate remains unqualified until all 108 profile/check combinations (6 profiles × 18 checks) have real passing execution evidence, evidence provenance has been verified, and the separate production/security gates pass.
