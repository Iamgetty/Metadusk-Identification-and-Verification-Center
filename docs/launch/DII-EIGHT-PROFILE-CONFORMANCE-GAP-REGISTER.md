# DII Eight-Profile Conformance Gap Register

**Status:** implementation and evidence register only; no profile is production-qualified.  
**Baseline:** 8 owner-approved profiles × 18 required checks = 144 profile/check combinations.  
**Decision:** fail closed; synthetic fixtures and CI are coverage evidence only, never production qualification.

## Authoritative profile matrix

The four storage/state arrangements are independent of the two identity-authority models. DII State Authority is an optional fourth arrangement, not a universal dependency.

| Storage/state arrangement | First-party authority | Delegated authority |
|---|---|---|
| Standalone | Required profile | Required profile |
| Customer-owned database | Required profile | Required profile |
| Metadusk MIS | Required profile | Required profile |
| Optional DII State Authority | Required profile | Required profile |

The full profile set is therefore:

- `standalone:first-party`
- `standalone:delegated`
- `customer-owned:first-party`
- `customer-owned:delegated`
- `metadusk-mis:first-party`
- `metadusk-mis:delegated`
- `dii-state-authority:first-party`
- `dii-state-authority:delegated`

Each profile must independently execute all 18 checks. No evidence is borrowed across storage arrangements or identity authorities.

## Current implementation status

The evidence normalizer now has explicit source mappings for:
- `sessions.expiry`: the customer identity provider must create an already-expired synthetic session using its own storage path; DII verifies rejection and invokes the provider's explicit fixture-cleanup contract.
- `audit.history`: provider-owned synthetic fixture, actor/subject linkage, cross-tenant isolation, append-only mutation rejection, tamper detection, sensitive-field redaction and cleanup.
- `privacy.export`: provider-owned synthetic fixture, subject binding, completeness, cross-tenant denial, data minimization, credential exclusion and cleanup.
- `privacy.deletion`: provider-owned synthetic fixture, request/finalization, dependent-record resolution, credential retirement, audit integrity, legal-hold blocking, backup tombstone propagation, restore replay/idempotency, fail-closed authentication gating and cleanup.

These are provider-neutral contracts and executable runner paths. Their presence does not mean a real provider has been configured or executed. Normalized results remain `observed-pass-unverified`; `evidenceAuthenticated` and `productionQualified` remain false.

Current executable-source position:
- `identity.registration` now has a guarded repository and application-service conformance runner for the customer-owned PostgreSQL × first-party profile. It covers atomic create, idempotent retry, changed-payload conflict, tenant/client scope, concurrent single-subject creation, fresh-adapter restart recovery, scoped service authorization, credential-field rejection, no-credential persistence read-back and synthetic cleanup. This is synthetic conformance evidence; it does not prove the live MAS mTLS route, an independently authenticated production provider execution, or production qualification.
  - Entry point: `npm run conformance:first-party-registration`.
  - Requires `NODE_ENV=staging|test`, `DII_CONFORMANCE_EXECUTION_APPROVED=true`, `DII_CONFORMANCE_STORAGE_MODE=customer-owned`, `DII_CONFORMANCE_IDENTITY_AUTHORITY=first-party`, an absolute protected cell environment file (mode 0400/0600), and an absolute trusted fixture module path.
  - The trusted fixture must explicitly identify `targetEnvironment` matching `NODE_ENV`, `storageMode=customer-owned`, `databaseOwner=customer`, `databaseProvider=postgres`, `isolated=true`, and `syntheticOnly=true`; expose a healthy repository factory, namespace-scoped cleanup, cleanup read-back verification, `verifyNoCredentialMaterial` read-back, and optional close. The fixture's provider/environment declarations are trusted-operator attestations, not independently verified provider evidence; the runner always reports `evidenceAuthenticated=false` and `productionQualified=false`.
  - The runner now also invokes the actual `DiiMasRegistrationService` over the same repository adapter. It verifies scoped operation authorization, idempotent service-level create/retry, denial before repository writes, rejection of password fields at both request and identity levels, and database read-back that the synthetic principal has no credential material. The injected trusted caller is a scoped test principal; this does not qualify the live mTLS/signature transport, which remains separately tested.
- `identity.registration` remains without a source for standalone, MIS and optional State Authority variants except where the separate portable-authority runner applies.
- `identity.proofing` remains without a complete shared source for the customer-owned PostgreSQL × first-party profile; the portable proofing runner is limited to the optional DII State Authority × first-party profile.
- `identity.lifecycle` remains without a complete shared source for the customer-owned PostgreSQL × first-party profile; existing delegated and portable lifecycle runners apply only to their own authority/storage profiles.

Delegated customer registration remains distinct: DII must not create shadow customer accounts. The new expiry, audit and privacy runners do not implement production deletion, define retention policy, authorize destructive operations, or establish independent evidence trust.

## Execution boundary

The single-profile command is `npm run conformance:storage-mode-profile` from `apps/identity-core`. It requires:
- `NODE_ENV=staging` or `test`
- `DII_CONFORMANCE_EXECUTION_APPROVED=true`
- one explicit storage-mode and identity-authority selection
- a protected per-cell environment file owned by the executing user and mode 0400 or 0600
- separately configured, provider-owned synthetic tenants and operation-specific write authorization

Each profile runner launches isolated provider CLIs. The parent process does not enable write authorization. Provider module paths and credentials must be supplied through the protected per-cell configuration. No production endpoint, customer identity, production key or production database may be used.

## Qualification rules

1. All 144 profile/check combinations require real profile-specific execution.
2. Provider output must be preserved with independent provenance, freshness and integrity verification.
3. Missing, stale, ambiguous, duplicated, cross-tenant or failed evidence remains incomplete/failed.
4. Unit tests, CI, mock providers, configuration flags, hand-authored reports and source-file presence do not qualify a profile.
5. The customer-owned database profile requires customer-supplied endpoint, CA/SAN and trust evidence; no customer database is provisioned by DII.
6. MIS remains a storage-only authority and does not become a credential vault, IdP, authenticator, or signing authority.
7. MAS remains the credential/session authority; DII does not receive or persist passwords, verifiers, passkeys, MFA factors or authentication sessions.
8. The standalone profile must meet its approved no-database/no-unapproved-store architecture.
9. Strict incremental infrastructure cost remains USD 0.00. Unknown billing is not zero; no paid service, trial, credit or assumed free tier is accepted as proof.
10. MTS remains independent and must not be changed to qualify DII.

**Disposition:** all eight profiles remain unqualified pending real provider execution, independently verifiable trust roots, evidence review, operational readiness and the separate launch gates.


## Implementation evidence update — 2026-12-27

The following source implementation is now merged to `main`:

- PR #537, merge commit `cfa4cb842727840d89da711a076b9e96dab5d90c`, adds tenant-scoped DII identity-state operations to the existing State Authority Worker: identity create/recover/read, proofing-decision/evidence-reference binding, status transitions, lifecycle outbox claim/acknowledgement, audit receipt append/read/verification, and export/deletion.
- PR #538, merge commit `cc16e0acf8956ab721ed9a296ba70f123a099d51`, links MAS registration to DII identity state using the same subject reference, emits DII identity audit history, backfills legacy MAS registrations on subject resolution, propagates DII status to MAS principal resolution, and removes linked identity data after acknowledged lifecycle delivery while retaining a non-PII replay-prevention tombstone.

PR #538's complete Verification Platform CI passed after retry, including service typecheck/tests, Identity Core unit and PostgreSQL integration tests, SDK and CLI tests, secret/dependency/SBOM checks, isolated runtime qualification jobs, and the production-release-gate check. The DII signer configuration, provider/VPC qualification, production image publisher qualification, and GitHub-hosted staging smoke workflows also passed.

These are source and synthetic integration-test results only. They do not prove a live MAS revocation consumer transport, production State Authority runtime adapter, real provider execution, independent evidence trust, or production qualification. No profile status is promoted by these merges. The 8 profiles × 18 checks (144 combinations) remain unqualified until each required profile-specific provider execution and evidence requirements are met.
