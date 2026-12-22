# DII–MAS registration authority readiness audit — 2026-12-22

**Scope:** current DII mainline after PRs #365, #366 and #367.  
**Disposition:** the code-level subject-resolution and signed service-channel chain is integrated, but the production trust providers, durable registration authority, profile-specific providers and independent billing evidence are not qualified. DII is not launch-ready.

## 1. Current merged implementation

- **PR #365** merged the PostgreSQL MAS tenant-to-organisation registry, subject authorizer and subject-reference registry, the credential-free tenant/client-scoped subject-resolution service, persistence wiring and an explicit operator trust-module loader.
- **PR #366** merged the signed MAS authorization exchange and opt-in HTTPS listener, plus tenant/client/principal-scoped operation authorization for MAS registration and subject resolution.
- The signed service channel requires authorized MAS mTLS, Ed25519 request signatures, exact request-body digest verification, freshness and replay checks, and a DII-signed response bound to the request.
- Subject linking rechecks active tenant binding, organisation, actor membership/role and principal membership/service identity inside the database transaction that creates the mapping and audit event. Revocation rechecks the active binding and actor authority in its transaction.
- The listener remains disabled unless explicitly enabled and all trust/runtime dependencies are supplied. Missing dependencies fail closed. No certificate, key, secret, endpoint, route, database migration, deployment or production traffic was provisioned by these merges.

These merges establish implementation boundaries and test coverage. They do not prove that an external MAS authority or live trust provider is connected.

## 2. External trust roots still missing

The production operator trust module must supply and qualify:

1. `verifyTenantBindingEvidence()` — independently verifies that the exact MAS tenant is legitimately bound to the exact DII organisation under the configured MAS authority.
2. `verifyTenantBindingEvidenceHealthCheck()` — establishes freshness/readiness of the tenant-binding evidence source.
3. `evidenceVerifier.verifyMasSubjectLink()` — independently verifies that the exact opaque MAS subject reference belongs to the selected DII principal/service identity under that tenant and authority.
4. `evidenceVerifier.healthCheck()` and provider-level health — prove the evidence source is available and current.

A callback that returns true, caller-supplied organisation IDs, email equality, a registration response, an unverified upload, a local DII database lookup or synthetic test fixtures are not independent trust roots. Missing or stale evidence must continue to deny binding/linking. No production implementation of these verifiers is connected or qualified.

## 3. Registration persistence is a separate authority

The credential-free registration service accepts a validated v0.1 request and calls a `registrationRepository.registerOrRecover()` port. The service authorizes the exact tenant, client and principal type before repository access and returns privacy-safe outcomes.

The port contract still requires a real durable implementation that atomically binds:
- tenant + client + `registrationRequestRef`;
- canonical request content;
- the stable principal and subject references;
- the corresponding identity/audit state.

Required semantics include exact-content retry returning the same references, changed-content conflict without disclosing references, duplicate detection, concurrent single-winner behavior, process-restart recovery and cross-instance consistency. Unit tests and a provider-neutral HTTP runtime do not prove these properties against a live authority. No qualified production registration repository is connected.

The MAS side also requires a durable enrollment/credential workflow that survives DII success followed by MAS persistence failure, changed-password retry, concurrent enrollment and ambiguous network outcomes. The v0.2 design notes in this directory are proposals only; v0.1 remains normative until a coordinated versioned contract is approved. Do not invent pending/activation endpoints or change either repository's runtime based on a proposal.

## 4. Eight-profile qualification remains outstanding

The current owner-approved matrix is four storage/state arrangements × two identity-authority models:

- standalone × first-party/delegated;
- customer-owned database × first-party/delegated;
- Metadusk MIS × first-party/delegated;
- optional DII State Authority × first-party/delegated.

Each profile requires 18 checks: 144 profile/check combinations in total. The State Authority arrangement is optional, not a universal dependency. The process-backed runners now include session expiry, audit history, privacy export and privacy deletion coverage, but their normalized results are unauthenticated observations. First-party registration, proofing and identity lifecycle remain incomplete. No profile is production-qualified.

The customer-owned database path additionally depends on customer-controlled migrations, role-to-tenant mapping, CA/SAN and a live TLS verify-full endpoint. The DII adapter's readiness checks are merged, but no customer endpoint has been supplied or connected. TradeMate PR #405 remains separate and unmerged.

## 5. Cost and launch gates

The strict incremental infrastructure cost requirement is **USD 0.00**. CI success, a skipped image publish, existing infrastructure, free-tier assumptions, trials or credits are not independent billing evidence. Unknown billing remains unknown. No new paid service or infrastructure was provisioned by the merged PRs.

The following remain separate blockers:
- real independent tenant-binding and subject-link evidence providers;
- live durable MAS/DII registration repository qualification and MAS-side recovery semantics;
- all eight profile-specific provider qualifications and evidence provenance;
- customer-owned database endpoint/CA/migration evidence where that profile is selected;
- independently verifiable USD 0.00 billing evidence;
- separate security/privacy/operational acceptance.

MTS remains independent and unchanged. No production migration, deployment, release, route change, secret/key creation or customer identity processing is authorized by this audit.
