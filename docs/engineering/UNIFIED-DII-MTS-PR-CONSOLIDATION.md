# Unified DII + MTS Pull Request Consolidation Ledger

Status: Active consolidation record; not a merge approval
Repository: Iamgetty/metadusk-identity
Branch: integration/dii-mts-unified-pr
Base: main at branch creation; verify exact SHA before each integration
Created: 2026-12-06

This is the canonical working record for consolidating the open DII/MTS pull requests into one reviewed integration PR. Update it whenever a PR, review, decision, test, branch head or integration result changes. Do not rely on chat history as the project record.

## 1. Binding architecture decisions

### DII — Digital Identity Infrastructure

- DII must operate without requiring a database.
- A client's own database is an optional integration. The client owns its database, schema, credentials, identity data, sessions, metadata, backups, retention and availability.
- DII must also work in its database-free configuration. The chosen provider/delegation contract determines the authority for identity/session/metadata/protocol state. Never silently fall back to a Metadusk-owned DB or process-local state where durable customer authority is required.
- A PostgreSQL driver/adapter does not prove that DII requires a Metadusk database. Distinguish a driver for an optional client-owned DB, an optional development/test adapter, and a Metadusk-owned database.
- Do not make first-party PostgreSQL authority mandatory through docs, runtime guards, release gates, Docker/Compose, CI, migrations or env templates unless the owner explicitly changes the architecture.
- A TradeMate-specific customer adapter is an optional integration example, not a default DII dependency. Never use TradeMate infrastructure or credentials as Metadusk infrastructure.
- Delegated customer-provider mode and database-free operation must remain supported. Customer-database mode is optional, never universal.
- Any stateful capability must declare its authority and consistency semantics. Do not replace a DB with Redis, KV, D1, DynamoDB, object storage, queues, filesystem state or another hidden persistence service without explicit approval.

### MTS — Metadusk Trust Services

- MTS remains database-free and must not retain customer identities, credentials, sessions, MFA secrets, verification evidence, provider payloads, screening results or transaction payloads.
- MTS processes verification requests transiently. Customers own durable attempts, correlation, retention, deletion, audit, appeals and final business decisions.
- Do not add a DB, cache, queue, evidence/result store or retry ledger to MTS.
- Parser isolation/readiness must fail closed when the required isolated parser boundary is absent or insecure.

### Cross-service rules

- No production activation, provider activation, Cloudflare/AWS mutation, IAM change, paid resource, secret change or deployment is implied by this code/documentation consolidation.
- Green CI is not merge authorization. Preserve branch protection and independent review; do not describe self-approval as independent approval.
- Never use Render for current checks; current Metadusk checks are Cloudflare and AWS. Do not use AppDeploy.
- Do not touch TradeMate infrastructure, credentials, domains or databases.
- Tie factual status claims to exact SHAs and timestamps.

## 2. Live open PR inventory — snapshot 2026-12-06

GitHub search returned the following 21 original PRs as open (22 open PRs including consolidation PR #141). Re-fetch state and exact head before integration.

| PR | Title | Head branch | Head SHA | Base | Commits / files | Disposition |
|---|---|---|---|---|---|---|
| [#140](https://github.com/Iamgetty/metadusk-identity/pull/140) | MTS isolated parser readiness | security/mts-parser-socket-readiness | e4946ae32bbbb812a185b5d268269b762b14ecce | main | 3 / 3 | Candidate; readiness endpoint and private AF_UNIX socket checks; inspect full source and tests. |
| [#139](https://github.com/Iamgetty/metadusk-identity/pull/139) | DII production migration verification | security/dii-production-migration-verification | 47644cebe1e33837e82226fdc987a457af41a1a0 | main | 8 / 3 | Read-only migration checksum verifier may apply to optional client-DB adapter only. Mandatory first-party PostgreSQL production gate conflicts with DII optional-DB architecture; redesign. |
| [#138](https://github.com/Iamgetty/metadusk-identity/pull/138) | DII Cloudflare Access JWT signatures | security/verify-cloudflare-access-jwt-signature | 4b15107767156af674c57aca5f27d5b42e7225a9 | main | 14 / 5 | Candidate security fix: RS256 signature verification, JWKS caching/rotation, claims, fail-closed outage handling. Re-review exact head. |
| [#137](https://github.com/Iamgetty/metadusk-identity/pull/137) | MTS database-free runtime guard | security/mts-database-free-runtime-guard | 6f9fdf7c1044d29e122886c6520a2ea10af6d797 | main | 4 / 2 | Candidate; checks MTS manifest, lockfile and imports for DB clients/drivers/ORMs. Review guard coverage. |
| [#135](https://github.com/Iamgetty/metadusk-identity/pull/135) | DII first-party/delegated profile docs | docs/dii-first-party-authority-profile | 61b1061a87f16489f17f95df5dc47fee6052d337 | main | 1 / 1 | Do not merge as-is. Rewrite to state client DB is optional and DII works without one; remove any mandatory first-party PostgreSQL premise unless explicitly approved. |
| [#134](https://github.com/Iamgetty/metadusk-identity/pull/134) | Dec 6 launch evidence | docs/current-launch-evidence-2026-12-06 | 8f5990137a3d2217df3c92fc803319feb995bfa8 | main | 9 / 1 | Reconcile dated evidence. Remove absence of DII-owned DB as blocker. Revalidate all time-sensitive Cloudflare/AWS/MTS/Smile ID claims. |
| [#123](https://github.com/Iamgetty/metadusk-identity/pull/123) | MTS customer-owned source resolver boundary | docs/mts-customer-source-resolution-boundary | f26485a58fe5da6094617993896c7f21ed35a2c4 | main | 4 / 1 | Proposed signed tenant-bound resolver. Design only; privacy/security review; no persistence or raw ID fields in public request. |
| [#119](https://github.com/Iamgetty/metadusk-identity/pull/119) | MTS read-only production host qualification | release/mts-production-host-qualification | 577d6a2642173d247f61bd49c3b501e4f89dbceb | main | 7 / 2 | Candidate evidence docs/scripts only after current infrastructure and authorization revalidation. |
| [#120](https://github.com/Iamgetty/metadusk-identity/pull/120) | MTS production topology proposal | release/mts-production-deployment-proposal | 61c6f5affba189586776c889a72d42caa9763bb8 | main | 10 / 1 | Design proposal only; egress/operator access/cost gates unresolved; no infrastructure changes. |
| [#132](https://github.com/Iamgetty/metadusk-identity/pull/132) | MTS restricted non-production operator | security/mts-restricted-operator-proposal | 74b53092bc837341374cd5f06a74b47e564607ad | main | 5 / 1 | Proposal only. SSM command-output wildcard permission is a material shared-account risk; do not deploy as-is. |
| [#136](https://github.com/Iamgetty/metadusk-identity/pull/136) | Shared-host Access assertion forwarding test | test/shared-host-access-assertion-forwarding | 844af209a71996fa7006465c472dd962b219c083 | main | 2 / 1 | Candidate test: Worker preserves Cf-Access-Jwt-Assertion to DII token endpoint. |
| [#45](https://github.com/Iamgetty/metadusk-identity/pull/45) | Parser/document assurance | assurance/run1-batch04-parser-document-assurance | 814e60f6e0ef235900c0218101d82fd467e40802 | main | 2 / 2 | Stale branch. Comment says workflow filter change already superseded on main. Do not merge wholesale; reconcile only still-valid report delta. |
| [#62](https://github.com/Iamgetty/metadusk-identity/pull/62) | Customer-owned DB authentication mode | feature/customer-database-authentication-mode | 584cac0ec42f3986a1f328db112af62ad69f7844 | release/run3-batch12-controlled-rollout | 74 / 21 | Optional customer-owned PostgreSQL adapter, not Metadusk DB. Verify test seam fix, TLS/tenant/role/function security and full database-free DII profile. Stacked on stale release base. |
| [#63](https://github.com/Iamgetty/metadusk-identity/pull/63) | Zero-cost Lambda sandbox gateway | sandbox/zero-cost-lambda-runtime | 922068f353e59eec6ab082001390eac4cc45af12 | feature/customer-database-authentication-mode | 60 / 32 | Stacked on #62. Blocked: long-lived AWS access/secret keys in Worker secrets; Function URL network reachable. Require short-lived/federated auth, least privilege and end-to-end qualification. #64/#65 are integrated into this branch but do not clear blocker. |
| [#66](https://github.com/Iamgetty/metadusk-identity/pull/66) | Cloudflare remote Ed25519 signer | feature/cloudflare-remote-ed25519-signer | 4fc258b198c3d8825293160ed41453f1f522b794 | feature/trademate-customer-metadata-store | 50 / 23 | Stacked remote signer. Review finding: returned signature was not locally verified against active public JWK and exact signing input. Verify latest fix; never trust signature length alone. |
| [#61](https://github.com/Iamgetty/metadusk-identity/pull/61) | First-party identity and account security | batch1/metadusk-first-party-authority | 779d74d1d813590c2ce85bbdb8283ba4d782531b | release/run3-batch12-controlled-rollout | 119 / 57 | Large historical branch, stale/diverged. Do not merge wholesale. Extract only features approved under current DII boundaries; reconcile MAS ownership and no-required-DB model. |
| [#52](https://github.com/Iamgetty/metadusk-identity/pull/52) | Independent production assessment protocol | assessment/run3-batch11-independent-production-assessment | bdffc16e59f8ddead38cf76d84a9ce5cebb7a170 | main | 1 / 1 | Process/evidence document, not an actual independent assessment. |
| [#49](https://github.com/Iamgetty/metadusk-identity/pull/49) | Customer provider integration assurance | integration/run2-batch08-customer-provider-assurance | 63b9da639dda94a9fcf9bf2f6d24bb6cc0e94f6c | main | 1 / 1 | Assurance report; provider conformance, privacy/legal and recovery evidence remain distinct gates. |
| [#56](https://github.com/Iamgetty/metadusk-identity/pull/56) | Cloudflare Worker HTTP bridge preflight | cloudflare/worker-http-bridge-preflight | 2451e5414647b98078178aabd147bf39397b4bd1 | release/run3-batch12-controlled-rollout | 4 / 3 | Compatibility preflight only; Worker intentionally fail-closed/not-ready, not live DII runtime. Stale release base; selective review. |
| [#33](https://github.com/Iamgetty/metadusk-identity/pull/33) | No-persistence qualification gaps | audit/post-merge-no-persistence-qualification | 1ce2eb7a1900a5510405bc147e8479ad0a033b22 | main | 1 / 1 | MTS static review report only; does not prove live privacy/runtime behavior. |
| [#25](https://github.com/Iamgetty/metadusk-identity/pull/25) | Release gate reconciliation | docs/post-merge-release-gate-status | b39852c2eb8e720b972e66e9f66b8c0136e89fea | main | 1 / 1 | Historical release-gate correction; recheck current rulesets and branch protection. |

## 3. Review findings and comments to preserve

- PR #45: a top-level comment says workflow-trigger changes are superseded on current main; branch stale; do not merge wholesale.
- PR #62: review found test seam mismatch. Factory ignored injected readFileImpl/poolFactory, risking real filesystem read and real pg pool in tests. Author said readFileImpl injection was added and PoolClass retained. Verify latest head.
- PR #63: review found long-lived AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY in Worker secrets and publicly reachable Function URL. Author explicitly held PR in draft until short-lived/federated invocation and least privilege replace static keys. #64/#65 do not clear this.
- PR #66: review found remote signer checked kid and base64url length only, not Ed25519 signature locally against active public JWK and exact signing input. Verify fix and add invalid-signature regression test.
- PR #120/#132: operator access proposals retain unresolved account isolation, wildcard SSM output-read permission, egress and audit/retention concerns. #132 records IAM simulation and says not to deploy human operator role with wildcard in shared account.
- PR #134: dated evidence incorrectly lists missing DII production PostgreSQL as a blocker under the earlier first-party profile interpretation. Under current owner instruction, absence of a DII-owned DB is not a blocker. Revalidate every time-sensitive infrastructure observation.

## 4. Branch topology warnings

GitHub compare against main at inventory time:
- #61 branch: diverged, 18 ahead / 81 behind.
- #62 branch: diverged, 81 ahead / 182 behind.
- #63 branch: diverged, 128 ahead / 182 behind.
- #66 branch: diverged, 184 ahead / 182 behind.
- release/run3-batch12-controlled-rollout: diverged, 8 ahead / 40 behind.

These are compare metadata, not a statement that all commits are unique or should be merged. Do not merge stale branches wholesale. Re-fetch all refs before use.

## 5. Consolidation process

1. Re-fetch main SHA, every PR state/head/base, commits, changed-file patches, comments, reviews, inline threads and exact-head workflow results.
2. For every changed file classify: carry forward, rewrite, superseded, blocked, or historical evidence only.
3. Integrate by reviewed capability, not by merging stale branches.
4. Preserve provenance: original PR, exact source head SHA, source commits, review findings and integrated commit.
5. Rewrite DII documentation to accurately distinguish optional customer-owned DB integration from database-free DII operation. A client DB is optional; DII must work without one.
6. Ensure optional client DB mode is not a required package/config/deployment gate. Test database-free mode end-to-end without DB driver, DB URL, migrations or DB service. Separately test optional client DB mode with synthetic fixtures.
7. Keep MTS database-free and transient; retain dependency/runtime guards.
8. Correct release docs: absence of DII-owned DB is not a blocker. Keep MTS, provider, security, legal and operational blockers separate.
9. Review #63 static credential blocker and #66 signature-verification finding before considering those capabilities.
10. Reconcile #119/#120/#123/#132 proposals and accurately mark design-only/non-deployed status.
11. Run full tests, typecheck, security/SBOM/secret scans, lockfile checks, container/Compose qualification and exact-head GitHub Actions.
12. Open one consolidated draft PR from this branch to main, linking every source PR. Do not close original PRs until consolidated PR is accepted and merged.
13. No merge/deployment without owner approval and required independent review.

## 6. What is saved

This ledger is the canonical index. GitHub retains immutable PR/commit/patch/comment/review/workflow history. This file must keep exact source heads and link to that history. Append dated corrections; never silently overwrite earlier decisions. Update it at every work session.

## 7. Outstanding checklist

- [ ] Re-fetch current main and all 21 original PR heads/statuses.
- [ ] Inspect full changed-file patches in per-file slices; earlier large patch output was truncated and is not a complete line-by-line review.
- [ ] Capture missing comments/reviews/threads for #61, #52, #49, #56, #33 and #25.
- [ ] Trace ancestry and commits of #61/#62/#63/#64/#65/#66.
- [x] Verify #62 test seam injection and customer DB adapter isolation through source review and synthetic tests; independent security review remains required.
- [ ] Verify/fix #66 local cryptographic signature validation.
- [ ] Redesign or exclude #63 until federated/short-lived gateway auth is qualified.
- [ ] Rewrite #135 and reconcile #134 with optional-client-DB/database-free DII.
- [x] Inspect #139 and exclude mandatory first-party PostgreSQL production migration gate; optional adapter-only verifier is not yet required.
- [x] Integrate #136/#137/#138/#140 selectively and validate with exact-head CI.
- [x] Reconcile #119/#120/#123/#132 as read-only artifact/proposals; no deployment or IAM/host mutation.
- [x] Reconcile #25/#33/#49/#52 historical evidence; #45 workflow change is superseded and not merged.
- [x] Add endpoint-by-endpoint DII database-free and optional customer DB state-authority matrix.
- [x] Add unified DII/MTS architecture contract, repository AGENTS.md continuity rules and dated consolidation ledger.
- [ ] Run full exact-head CI and independent review.
- [ ] Open one consolidated draft PR; keep originals open until accepted/merged.

## 8. Session log

### 2026-12-06 — initial consolidation inventory

- GitHub search returned 20 open PRs listed above.
- Metadata fetched for all 21: titles, state, base/head branches, head SHAs, commit counts and changed-file counts.
- Patches fetched for all 21; major patches reviewed at summary level. Some large patch output was truncated and must be fetched in file-specific slices before claiming line-by-line review complete.
- Reviews, inline threads and top-level comments fetched for #140, #139, #138, #137, #135, #134, #123, #119, #120, #132, #136, #45, #62, #63 and #66. Remaining #61, #52, #49, #56, #33 and #25 still need capture.
- #62 test seam issue and author follow-up captured. #63 static AWS key blocker captured. #66 local signature-verification finding captured.
- No PR merged or closed. No production infrastructure changed.
- Created integration branch from main. This ledger is the first durable record on that branch.


### 2026-12-06 — durable architecture correction and documentation pass

- Created owner-directed architecture contract: docs/architecture/DII-MTS-DATABASE-OWNERSHIP-AND-OPERATING-MODES.md.
- Updated README.md, architecture/mivc-architecture-and-service-boundaries.md, services/digital-identity-infrastructure/README.md and docs/operations/FINALIZATION-AND-LAUNCH-ROADMAP.md to state that DII operates without a database and customer-owned DB integration is optional.
- Updated apps/identity-core/deploy/SELF-HOSTED.md to mark the Metadusk first-party PostgreSQL profile and its separate Compose profile as legacy/non-default pending explicit review. No runtime code or environment templates were deleted or activated.
- Consolidation branch current head after these documentation commits: f4f4dbfa9d2f224ca023f3dfdc749663aacc1069.
- Additional PR review data captured: #61 has a historical scope-blocker review saying its first-party PostgreSQL authority must not merge into the delegated release without explicit owner scope approval. #45 has a stale-branch comment. #62 has a test-injection finding and author follow-up. #63 has the long-lived AWS key blocker. #66 has the local Ed25519 signature verification finding.
- PR #66 latest source still returns the remote signature after checking only kid and base64url length; local cryptographic verification is not present in the fetched head. Keep blocked until fixed and tested.
- PR #63 latest Worker gateway source still requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY as environment values and signs Lambda Function URL requests with them. Keep blocked; do not integrate as-is.
- No PR merged or closed. No production infrastructure changed. Documentation updates are on the integration branch only.


### 2026-12-06 — consolidation PR opened and selective feature integration

- Opened draft consolidation PR #141: https://github.com/Iamgetty/metadusk-identity/pull/141
- Current consolidation branch: integration/dii-mts-unified-pr. Latest verified branch/PR head at this note: 2d0855d11e887403c1ec2383d40dd765518ad884. Re-fetch before relying on this SHA.
- PR #141 is draft, open, unmerged, and targets main. Original PRs remain open.
- PR #62 optional customer-database authentication mode was ported selectively: customer auth provider contract, TradeMate reference adapter, tests, password-hash compatibility, self-hosted preflight, Docker adapter packaging and graceful provider lifecycle. The current main entrypoint was restored as the integration base and the optional customer DB mode was added without removing the existing first-party account-security or AWS workload OIDC code. DII's own persistence remains memory in customer modes.
- The DII MFA route now supports both the existing /v1/sessions/mfa path and the documented /v1/sessions/mfa/verify path. AuthenticationService accepts the object-based and legacy argument forms so existing account-security behaviour remains compatible.
- The optional TradeMate customer-owned metadata and rate-limiter adapters from the #63/#66 feature lineage were ported selectively with their synthetic tests. The #63 Lambda gateway and static AWS key design were not ported.
- PR #66 remote Ed25519 signer and signing Worker modules/tests/runbook were ported selectively. The provider now checks canonical 64-byte Ed25519 signature encoding and verifies the signature locally against the configured active public JWK and exact signing input. A forged-signature regression test was added. The signing route was added to the existing shared DII/MTS Cloudflare Worker without replacing its service routing with the PR #63 Lambda gateway.
- PR #66 graceful shutdown was improved to attempt all cleanup functions even when one provider cleanup fails; DII now closes customer auth, metadata, rate-limiter and signing provider integrations where supported.
- Added explicit DII database-free runtime integration test: with no database URLs and no customer DB module configured, the process starts, becomes ready and successfully registers a synthetic identity.
- First complete CI run for PR #141 exact head de06151597ac88346983ae71f2fda4b95388eef7 (run 47633244798) completed successfully: Identity Core tests, service typecheck/tests, MTS production-image isolated runtime qualification, container/Compose validation, SDK/CLI tests, DII/MTS SDK typechecks, x86_64 and aarch64 parser seccomp checks, secret/dependency/SBOM checks, and aggregate production-release gate all passed.
- The later env-example-only commit 2d0855d11e887403c1ec2383d40dd765518ad884 occurred after that successful run; exact-head checks for this later commit must be re-confirmed.
- The PR currently contains 57 changed files and 72 commits at the last metadata read. It remains a draft and must not merge until exact-head CI, complete review, independent approval and the remaining architecture/PR reconciliation are complete.
- No original PR was closed or merged. No production infrastructure, secrets, IAM, Cloudflare configuration, provider activation or deployment was changed.


### 2026-12-06 — continuity instructions and exact-head validation note

- Added root AGENTS.md. It instructs future contributors/agents to read this ledger and the DII/MTS architecture contract before any work, and records the non-negotiable DII optional-client-DB/database-free and MTS zero-database rules.
- Added comments to apps/identity-core/deploy/identity.env.example showing the optional TradeMate metadata and distributed rate-limit adapter module paths; this is documentation/configuration guidance only.
- Current PR #141 head after these commits must be re-fetched before further changes. PR remains draft/open/unmerged.
- Full CI run 47633244798 passed at code head de06151597ac88346983ae71f2fda4b95388eef7. It included Identity Core tests (including the new database-free runtime registration test and customer DB MFA tests), service typecheck/tests, MTS production image isolated qualification, Compose/container validation, SDK/CLI, parser seccomp on both architectures, secret/dependency/SBOM and aggregate release gate.
- A later run at b9ab803cbebdc766346fd97c1a16b3964d89f94c passed the Identity Core, SDK/CLI, container, parser x86_64, secret/dependency/SBOM, synthetic-provider runtime smoke and first-party account-security integration checks. Service typecheck and MTS image qualification were cancelled by workflow concurrency; the aggregate release gate consequently failed on cancelled dependencies. The documentation-only AGENTS/env-example/ledger updates after the earlier full green run do not alter runtime source, but exact-head green checks remain a pre-merge requirement.
- No original PRs were closed or merged. No infrastructure, secrets, IAM, Cloudflare configuration, provider activation or deployments changed.


## 9. Exact changed-file inventory from original PR patches

The following paths were read from each original PR's patch metadata. GitHub remains the immutable source for the complete patch text and commit history; this index preserves the changed-file scope so a future review does not need to rediscover it.

### PR #140
- apps/verification/scripts/qualify-container-runtime.mjs
- apps/verification/src/server.ts
- apps/verification/test/server.test.mjs

### PR #139
- apps/identity-core/src/index.mjs
- apps/identity-core/src/migrations.mjs
- apps/identity-core/test/migrations.test.mjs

### PR #138
- apps/identity-core/docs/RESEND-EMAIL-RELAY.md
- apps/identity-core/src/aws-workload-oidc.mjs
- apps/identity-core/src/http-server.mjs
- apps/identity-core/test/aws-workload-oidc-http.test.mjs
- apps/identity-core/test/aws-workload-oidc.test.mjs

### PR #137
- apps/verification/package.json
- apps/verification/scripts/verify-no-persistence-dependencies.mjs

### PR #135
- docs/operations/FINALIZATION-AND-LAUNCH-ROADMAP.md

### PR #134
- docs/release/CURRENT-LAUNCH-EVIDENCE-2026-12-06.md

### PR #123
- apps/verification/CUSTOMER-SOURCE-RESOLUTION-BOUNDARY.md

### PR #119
- apps/verification/deploy/ssm/MTS-Production-Host-Qualification-Document.json
- apps/verification/src/production-host-qualification-document.test.ts

### PR #120
- apps/verification/deploy/MTS-PRODUCTION-DEPLOYMENT-PROPOSAL.md

### PR #132
- apps/verification/docs/MTS-RESTRICTED-OPERATOR-ACCESS-PROPOSAL.md

### PR #136
- apps/identity-core/test/cloudflare-worker.test.mjs

### PR #45
- .github/workflows/verification-platform.yml
- docs/audits/RUN-1-BATCH-04-PARSER-DOCUMENT-ASSURANCE.md

### PR #62
- .gitleaksignore
- README.md
- apps/identity-core/Dockerfile
- apps/identity-core/adapters/trademate-customer-database-auth.mjs
- apps/identity-core/deploy/CUSTOMER-DATABASE-AUTHENTICATION.md
- apps/identity-core/deploy/CUSTOMER-PROVIDER-INTEGRATION.md
- apps/identity-core/deploy/SELF-HOSTED.md
- apps/identity-core/deploy/identity.env.example
- apps/identity-core/scripts/self-hosted-preflight.mjs
- apps/identity-core/src/customer-database-authentication.mjs
- apps/identity-core/src/http-server.mjs
- apps/identity-core/src/index.mjs
- apps/identity-core/src/passwords.mjs
- apps/identity-core/src/runtime-lifecycle.mjs
- apps/identity-core/test/customer-database-authentication.test.mjs
- apps/identity-core/test/http-observability.test.mjs
- apps/identity-core/test/runtime-lifecycle.test.mjs
- apps/identity-core/test/self-hosted-operations.test.mjs
- apps/identity-core/test/self-hosted-preflight.test.mjs
- apps/identity-core/test/trademate-customer-database-auth.test.mjs
- docs/operations/FINALIZATION-AND-LAUNCH-ROADMAP.md

### PR #63
- .github/workflows/identity-staging-runtime.yml
- .gitleaksignore
- apps/identity-core/Dockerfile
- apps/identity-core/certs/README.md
- apps/identity-core/deploy/.env.sandbox.example
- apps/identity-core/deploy/CLOUDFLARE-EDGE-GATEWAY.md
- apps/identity-core/deploy/CUSTOMER-PROVIDER-INTEGRATION.md
- apps/identity-core/deploy/LAMBDA-EVENT-FUNCTION.md
- apps/identity-core/deploy/SELF-HOSTED.md
- apps/identity-core/deploy/TRADEMATE_SANDBOX_GATE.md
- apps/identity-core/deploy/ZERO-COST-SANDBOX-DEPLOYMENT.md
- apps/identity-core/deploy/build-lambda-zip.sh
- apps/identity-core/scripts/self-hosted-preflight.mjs
- apps/identity-core/src/aws-sigv4.mjs
- apps/identity-core/src/cloudflare-worker.mjs
- apps/identity-core/src/customer-metadata-store-conformance.mjs
- apps/identity-core/src/customer-metadata-store.mjs
- apps/identity-core/src/http-server.mjs
- apps/identity-core/src/index.mjs
- apps/identity-core/src/runtime-lifecycle.mjs
- apps/identity-core/src/trademate-postgres-metadata-store.mjs
- apps/identity-core/src/trademate-postgres-rate-limiter.mjs
- apps/identity-core/test/aws-sigv4.test.mjs
- apps/identity-core/test/cloudflare-worker.test.mjs
- apps/identity-core/test/customer-metadata-registry-conformance.test.mjs
- apps/identity-core/test/customer-metadata-store-conformance.test.mjs
- apps/identity-core/test/customer-metadata-store.test.mjs
- apps/identity-core/test/fixtures/github-staging-providers.mjs
- apps/identity-core/test/runtime-lifecycle.test.mjs
- apps/identity-core/test/self-hosted-preflight.test.mjs
- apps/identity-core/test/trademate-postgres-metadata-store.test.mjs
- apps/identity-core/test/trademate-postgres-rate-limiter.test.mjs

### PR #66
- .github/workflows/identity-lambda-package.yml
- apps/identity-core/adapters/trademate-customer-database-auth.mjs
- apps/identity-core/deploy/.env.sandbox.example
- apps/identity-core/deploy/CUSTOMER-DATABASE-AUTHENTICATION.md
- apps/identity-core/deploy/TRADEMATE_SANDBOX_GATE.md
- apps/identity-core/deploy/build-lambda-zip.sh
- apps/identity-core/src/cloudflare-remote-signing-provider.mjs
- apps/identity-core/src/cloudflare-signing-worker.mjs
- apps/identity-core/src/cloudflare-worker.mjs
- apps/identity-core/src/customer-identity-provider.mjs
- apps/identity-core/src/index.mjs
- apps/identity-core/src/managed-signing-key-store.mjs
- apps/identity-core/src/runtime-lifecycle.mjs
- apps/identity-core/src/trademate-postgres-metadata-store.mjs
- apps/identity-core/test/cloudflare-remote-signing-provider.test.mjs
- apps/identity-core/test/cloudflare-signing-worker.test.mjs
- apps/identity-core/test/customer-identity-provider.test.mjs
- apps/identity-core/test/fixtures/github-staging-providers.mjs
- apps/identity-core/test/runtime-lifecycle.test.mjs
- apps/identity-core/test/signing-key-provider-conformance.test.mjs
- apps/identity-core/test/trademate-customer-database-auth.test.mjs
- apps/identity-core/test/trademate-postgres-metadata-store.test.mjs
- docs/security/ed25519-key-rotation-runbook.md

### PR #61
- .github/workflows/identity-staging-runtime.yml
- .gitleaksignore
- README.md
- apps/identity-core/README.md
- apps/identity-core/deploy/SELF-HOSTED.md
- apps/identity-core/deploy/identity-metadusk.env.example
- apps/identity-core/deploy/identity.metadusk.env.example
- apps/identity-core/migrations/0008_first_party_account_security.sql
- apps/identity-core/migrations/0009_account_security_rate_limits.sql
- apps/identity-core/migrations/0010_mfa_totp_replay_protection.sql
- apps/identity-core/scripts/self-hosted-preflight.mjs
- apps/identity-core/src/authentication-service.mjs
- apps/identity-core/src/first-party-account-security.mjs
- apps/identity-core/src/http-server.mjs
- apps/identity-core/src/identity-service.mjs
- apps/identity-core/src/index.mjs
- apps/identity-core/src/permissions.mjs
- apps/identity-core/src/postgres-account-security-rate-limiter.mjs
- apps/identity-core/src/postgres-persistence.mjs
- apps/identity-core/src/runtime-lifecycle.mjs
- apps/identity-core/test/first-party-account-security.postgres.test.mjs
- apps/identity-core/test/first-party-account-security.test.mjs
- apps/identity-core/test/identity-platform.test.mjs
- apps/identity-core/test/organisation-security.test.mjs
- apps/identity-core/test/postgres-account-security-rate-limiter.test.mjs
- apps/identity-core/test/postgres-integration.test.mjs
- apps/identity-core/test/postgres-persistence.test.mjs
- apps/identity-core/test/runtime-lifecycle.test.mjs
- apps/identity-core/test/self-hosted-preflight.test.mjs
- apps/verification/README.md
- apps/verification/src/contracts.ts
- apps/verification/src/country-coverage.ts
- apps/verification/src/provider-execution.ts
- apps/verification/src/request-validation.ts
- apps/verification/src/scope-catalogue.ts
- apps/verification/src/server.ts
- apps/verification/src/stateless-verification.ts
- apps/verification/test/country-coverage.test.mjs
- apps/verification/test/provider-execution.test.mjs
- apps/verification/test/request-validation.test.mjs
- apps/verification/test/stateless-authorization.test.mjs
- apps/verification/test/stateless-verification.test.mjs
- architecture/mivc-architecture-and-service-boundaries.md
- governance/service-capability-register.md
- packages/verification-sdk/src/index.ts
- packages/verification-sdk/test/client.test.mjs
- services/digital-credential-services/README.md
- services/digital-identity-infrastructure/README.md
- services/digital-identity-infrastructure/package.json
- services/digital-identity-infrastructure/service.json
- services/digital-signature-and-trust-transactions/README.md
- services/identity-governance-and-administration/README.md
- services/identity-intelligence-services/README.md
- services/metadusk-trust-services/README.md
- services/metadusk-trust-services/package.json
- services/metadusk-trust-services/service.json
- services/privacy-and-consent-services/README.md

### PR #52
- docs/audits/RUN-3-BATCH-11-INDEPENDENT-PRODUCTION-ASSESSMENT-STATUS.md

### PR #49
- docs/audits/RUN-2-BATCH-08-CUSTOMER-PROVIDER-ASSURANCE.md

### PR #56
- .github/workflows/identity-cloudflare-worker-preflight.yml
- apps/identity-core/cloudflare/worker.mjs
- apps/identity-core/wrangler.toml

### PR #33
- docs/audits/POST-MERGE-NO-PERSISTENCE-QUALIFICATION-2026-12-01.md

### PR #25
- docs/verification-platform/RELEASE-GATES.md


### 2026-12-06 — exact-head validation completed

- PR #141 exact head: 78b1e4dedf7fa3578df361902865b77e2c38bca2.
- Verification platform CI run 47633696981 completed with every job successful: Identity Core tests, service typecheck/tests, MTS production-image isolated runtime qualification, self-hosted container/Compose validation, SDK and CLI tests, DII/MTS SDK typechecks, x86_64 and aarch64 parser seccomp, secret/dependency/SBOM checks, and the aggregate production-release gate.
- Identity GitHub-hosted staging runtime smoke run 47633699744 completed successfully: synthetic provider runtime/HTTP smoke and first-party PostgreSQL account-security integration.
- GitHub reported 14 check runs on exact head 78b1e4dedf7fa3578df361902865b77e2c38bca2; all 14 conclusions were success.
- Current branch head at this validation point is 78b1e4dedf7fa3578df361902865b77e2c38bca2. Any subsequent commit invalidates the exact-head claim and must be rechecked.
- Remaining open items are complete per-file/line-by-line review of the largest historical patches, full #64/#65 ancestry reconstruction, endpoint-by-endpoint capability matrix, independent review, final approval, and then merge/close-out of original PRs.


### 2026-12-06 — endpoint state-authority matrix

- Added docs/architecture/DII-ENDPOINT-STATE-AUTHORITY-MATRIX.md. It maps current DII route families to customer identity/session authorities, optional customer DB adapters, metadata/OAuth state providers, signing providers and rate-limit providers, and separately documents MTS transient processing.
- Updated root AGENTS.md to require future contributors to read the endpoint matrix before changing API or provider behavior.


### 2026-12-06 — exact-head CI and read-only launch infrastructure recheck

- Re-fetched PR #141: open, draft, unmerged; branch `integration/dii-mts-unified-pr`; exact head `21ddf94980cd4968983b1c769e6770fb217aeb90`. The 21 original PRs remain open. PR #141 has no submitted reviews and no inline review threads at this check.
- Exact-head Verification platform CI run **47634045069** completed successfully. Jobs included Identity Core tests, service typecheck/tests, MTS production-image isolated runtime qualification, container/Compose validation, SDK/CLI builds/tests, DII/MTS SDK typechecks, parser seccomp x86_64/aarch64, secret/dependency/SBOM, and aggregate release-gate validation.
- Exact-head Identity staging smoke run **47634045104** completed successfully: synthetic provider runtime/HTTP smoke and first-party PostgreSQL account-security integration. This is synthetic CI evidence, not real customer-provider qualification.
- Reviewed the current DII entrypoint, optional customer DB authentication adapter, remote Ed25519 signing provider, Worker router, MTS server readiness, and MTS no-persistence dependency guard. This was a targeted high-risk review, not a complete line-by-line review of every changed file or historical PR patch.
- Cloudflare read-only inventory (Metadusk Inc account): Worker `metadusk-identity` exists with VPC service bindings `DII_BACKEND` and `MTS_BACKEND`, matching the directory services `metadusk-dii-identity-api` (port 8788) and `metadusk-mts-verification-api` (port 8080). The Worker code still multiplexes MTS under the `/mts` path on the same Worker hostname. The account workers.dev subdomain is `metadusk`; both Worker scripts have workers.dev enabled. There are no Metadusk custom zones in the Cloudflare account inventory; the only zone returned is `trademate.cfd`. No Metadusk DII/MTS custom hostname/domain attachment was found.
- Cloudflare tunnel `metadusk-identity-vpc` reports healthy with four connections. Its current ingress configuration includes `dii-aws-oidc.trademate.cfd` and `dii-aws-oidc-token.trademate.cfd`, targeting `http://metadusk-dii-identity:8788`. This is a material cross-project/domain-boundary conflict with the explicit rule not to use TradeMate domains or infrastructure for Metadusk. No tunnel, DNS, Worker, route or configuration was changed. This must be corrected using an owner-approved Metadusk-owned domain and isolated routing before public launch.
- AWS read-only inventory in eu-north-1 (account 661406600284): one Metadusk-tagged running EC2 instance `metadusk-mts-nonprod` (t3.small, 10.80.1.64) in the non-production MTS VPC; a separate MTS production VPC (10.81.0.0/16) and two private subnets exist but no production compute was returned. No ECS clusters, Lambda functions, EKS clusters, load balancers or CloudFormation stacks were returned. The only other running EC2 instance and RDS database are TradeMate-tagged/named and must not be reused. No DII-specific compute/backend was identified by this inventory. Smile ID sandbox and production secret *names* exist in Secrets Manager; values were not read and their presence does not prove provider activation or qualification.
- The DII production startup guard in `apps/identity-core/src/index.mjs` still rejects `NODE_ENV=production` pending approved providers and release controls. MTS production verification POST remains deliberately disabled with HTTP 503 under the no-persistence release policy. Neither service is production-launchable from current evidence.
- User-directed topology requirement: DII and MTS must have separate subdomains. Current shared Worker host plus `/mts` path does not satisfy this. The exact Metadusk-owned parent domain and intended DII/MTS hostnames are not yet established in the inspected Cloudflare account. Do not invent hostnames or point either service at a TradeMate domain.
- Remaining Gate 1 items: complete all-file and historical patch review (including #61/#62/#63/#66 and #64/#65 ancestry), independent review/approval, and current-main/base reconciliation. No merge or original-PR closure.
- Remaining launch blockers: Metadusk-owned domain/hostnames and separate DII/MTS subdomains; remove TradeMate-domain tunnel ingress; qualify DII backend and MTS production runtime independently; qualify all four real customer providers (identity, metadata/OAuth state, signer/KMS/HSM, distributed limiter); complete independent security assessment (still NOT STARTED); privacy/legal agreements and approvals; operational ownership/recovery; explicit production deployment and route activation approvals.
- No AWS or Cloudflare resource, secret value, IAM policy, tunnel, DNS record, Worker binding, public route, provider or production deployment was mutated in this review.


## 9. Owner-directed topology correction and active implementation session — 2026-12-06

The earlier topology interpretation in this ledger and in the PR description is superseded by the owner's explicit clarification:

- DII and MTS share the same current non-production subdomain and backend environment.
- They are not to be split into separate backend deployments or separate subdomains as a launch prerequisite.
- DII and MTS retain distinct logical service responsibilities, route authorization and readiness checks inside the shared non-production environment.
- The current `/mts` path routing is part of the shared-host arrangement and must be verified for isolation; it is not itself a defect.
- A Metadusk-owned custom domain has not yet been purchased. Attaching one is deferred and is not a blocker for source consolidation or non-production implementation/testing.
- Historical tunnel ingress names under `trademate.cfd` remain cross-project configuration debt to resolve before exposing external OIDC flows. No DNS, tunnel, Worker or AWS changes are authorized by this clarification.

### Active implementation work

- Updated `AGENTS.md` to record the shared non-production backend model and prohibit assumptions about separate hosts/subdomains.
- Updated `docs/operations/FINALIZATION-AND-LAUNCH-ROADMAP.md` to remove separate-subdomain requirements and align the deployment gate to shared non-production backend verification.
- Updated `docs/operations/LAUNCH-ACCELERATION-100-ITEM-WORKSTREAM.md` to remove mandatory first-party DII PostgreSQL assumptions and make database backup/recovery requirements conditional on an explicitly selected customer-owned authority.
- Commits created in sequence: `5eadde8e54c23550fece99fefc44cf7531469d90`, `2d4a6e598f138169d3f46889b600384d0450fe11`, `934b49229b11f055152f40454ce242bc330fee48`.
- Current PR head at the last recheck: `934b49229b11f055152f40454ce242bc330fee48`. No workflow runs were returned for this exact head at the time of this entry; do not infer green CI from earlier commits.
- The earlier 2026-12-06 inventory statements about separate subdomains and missing Metadusk custom-domain attachment are historical observations, not current launch blockers under the owner's clarification.
- Remaining code work must prioritize non-production DII/MTS integration, route/authentication isolation, real provider conformance, parser qualification, and end-to-end synthetic tests. Production-only external approvals and deployment remain separate gates.


## 10. Shared-backend implementation and exact-head verification — 2026-12-06

Owner-confirmed non-production model: DII and MTS share the same current subdomain and backend environment. The implementation retains internal DII/MTS service routing and authorization boundaries; it does not create separate hosts or require separate subdomains.

### Code changes
- Worker rejects percent-encoded slash, backslash and NUL paths before dispatch to prevent ambiguous path parsing at the shared edge. Regression coverage asserts 400 and verifies neither backend receives the request.
- Worker removes the host-scoped DII browser cookie from MTS requests while preserving bearer authorization. Regression coverage asserts MTS receives no DII cookie and DII is not called.
- Extracted reviewed MTS provider/runtime composition into `loadConfiguredVerificationRuntime(env)` so the production and staging entrypoints use the same configuration logic.
- Added `apps/verification/src/staging-server.ts`, guarded by exact `NODE_ENV=staging`, explicit `METADUSK_VERIFICATION_STAGING_APPROVED=true`, and sandbox-only Smile ID environment. It requires explicit OIDC issuer and country-coverage configuration before listening.
- Added `npm run start:staging`, a separate Docker `staging` target defaulting its approval flag to false, and retained the final/default Docker target as production-forced `dist/server.js`.
- Added staging policy tests and CI that builds and inspects the staging image to prove the approval flag defaults false and the staging entrypoint is selected only for the explicit target.
- Updated MTS README and non-production deployment record. No non-production host deployment or configuration change has occurred.

### Validation
- Code head: `4e6b8574a0ac7e49e6cc13ab8b653fe0b184914c`.
- Verification platform CI: run `47636098088` — completed successfully. Service typecheck/tests, Identity Core tests, SDK/CLI, parser seccomp x86_64/aarch64, production MTS image isolation, staging image build/inspection, secret/dependency/SBOM, Compose and aggregate release-gate checks passed.
- Identity GitHub-hosted staging runtime smoke: run `47636098061` — completed successfully.
- An earlier intermediate CI run on `01e5861f35a269547b2838e672f74a953b15948d` failed due to a duplicate `enforceProductionLaunchPolicy` declaration introduced during extraction. The duplicate was removed in `9fcf4cbdefcd3e39398eb39f67329bbb38aa6f25`; the later exact code-head CI above passed.
- Current PR #141 remains open and draft. No independent review or merge authorization has been recorded.
- Next safe step: review the new code diff and run the staging image against approved sandbox-only configuration in the existing shared non-production environment after separate rollout authorization. Production startup, live verification, provider/country activation and production deployment remain gated.


## 11. Final shared-host route-isolation regression verification — 2026-12-06

Follow-up hardening after section 10:
- MTS responses now have `Set-Cookie` removed at the shared edge; MTS is bearer/API-only and cannot create host-scoped browser sessions that could collide with DII.
- Added a regression test proving an internal MTS redirect is rewritten to the public shared hostname while preserving the `/mts` prefix and query string, and proving MTS `Set-Cookie` is not forwarded.
- The encoded separator/NUL, request-cookie stripping, response-cookie stripping and MTS redirect tests all passed in service typecheck/test job on code head `64743b0321d4efbf6f9594003f8c6243e21371ca`.
- Verification platform CI run `47636349927` completed successfully, including all service, Identity Core, SDK/CLI, parser seccomp, isolated MTS image, staging-image, SBOM and aggregate release-gate jobs.
- Identity GitHub-hosted staging smoke run `47636349702` completed successfully.
- No live Worker configuration or shared non-production backend deployment was changed. The source changes are ready for the separately authorized non-production rollout step; production remains gated.


## 12. Distributed account-security rate-limiter qualification implementation — 2026-12-06

### Implemented
- Added `apps/identity-core/src/account-security-rate-limiter-conformance.mjs`, an isolated provider conformance runner for the existing asynchronous account-security rate-limiter contract.
- The runner requires explicit synthetic-write authorization, a reserved `mdi-conformance-*` tenant and a synthetic subject. It checks provider health, concurrent atomic enforcement for login and password-reset subject/IP policies, and rejection of unknown actions.
- Reports contain only random run IDs and check IDs/outcomes. They do not include tenant IDs, subject identifiers, IP addresses or provider error details. Test addresses use the reserved TEST-NET range. Rate-limit bucket records remain in the selected customer-owned test authority only until the provider's normal policy expiry.
- Added `npm run conformance:rate-limiter` with a staging/test-only CLI, explicit write-authorization flag, provider-module loading and redacted failure output.
- Added unit coverage for exact threshold/concurrency behavior, health failures, synthetic-tenant validation, CLI production refusal, explicit authorization and redacted output.
- Added operator instructions to `docs/identity/CUSTOMER-PROVIDER-CONFORMANCE.md`, including the distinction between in-memory harness tests and actual multi-process provider qualification.

### Validation and correction
- Implementation commits: `d8ed69a4bb748757380a601f09f21e8d350c629b`, `c52fdb7aa4899e1f294aaab70de6a021c9d76192`, `8e05a721e2a3fe09ae868af5d6d6aaa9d93a6aa8`, `845d45b8ab0bcfa5ee3a4d880e9bc7aad2c22e4d`, `8af4374d1f48a32db1f3ebbf4ffa5b45f6f81f08`, `f28737a33e5d04d974fc32673d06e57d348ce9ad`, and `b216a01f1c4e35fd00132bdf930140d30dc51ee5`.
- An initial CI run exposed a test assertion that expected a detailed CLI error, while the CLI intentionally emits a redacted generic failure. The assertion was corrected; no provider failure detail is printed.
- Exact code head `b216a01f1c4e35fd00132bdf930140d30dc51ee5`: Verification platform CI run `47637639661` passed; Identity GitHub-hosted staging smoke run `47637639517` passed.
- This qualifies the harness and repository tests only. No actual customer-owned rate-limiter provider has been run through it, and no production/distributed provider is thereby approved.
- No staging backend, database, secrets, Cloudflare, AWS or production configuration was changed.


## 13. Customer identity and account-security conformance execution blocks — 2026-12-06

### Implemented
- Added `npm run conformance:identity-provider` to execute the existing customer identity provider conformance runner against a trusted customer provider module. It requires staging/test mode, explicit write authorization, a reserved synthetic tenant and subject, and a protected absolute credential fixture file (owner-only mode 0400/0600, no symlink, bounded size). Valid and invalid synthetic credential objects are cleared after use; provider `close()` is invoked when available.
- Added `npm run conformance:account-security` to execute the account-security lifecycle conformance runner through a trusted fixture module. It requires staging/test mode, explicit write authorization, a reserved synthetic tenant matching the fixture, synthetic mail/recovery/MFA fixtures and the required post-reset/post-MFA session-observation callbacks. Fixture secrets are cleared and optional cleanup is invoked.
- Added a bounded best-effort `clearSensitiveValues()` utility for mutable synthetic fixture objects.
- Added CLI safety tests for production refusal, missing write authorization and rejection of non-synthetic tenants before provider/fixture module loading.
- Documented both execution contracts in `docs/identity/CUSTOMER-PROVIDER-CONFORMANCE.md`.

### Validation
- Implementation commits: `c9fa52090d38ebac25938e6024d751c09a877488`, `02c0c87daa49b21c2da7fe0bfd4ea1dfdd9f3562`, `a4911c7160d95bf9217b76928dd98c25d40eca42`, `8f5330be49b11ab4f44008a7b4424b32b96fb9cf`, `c13a22a9a0d7405957e3593b50b4da5ff0f8264e`, `d9556a12807f6c3f430a84e416c054559f0831c0`, `ccf050d61efd1f5daa81aa6fa1314ea5b8e41a85`, `67f735257b382bb525adc9f76f4f84d5a3647166`, `d61bc4d0f9258519510faa85082114fd7adccdb7`, `c0971adbde0a5ab81951791cc2f51fb034ecdc7f`, `7e4168fad2f5a9f62c82e6a49e45d85bd0ef6435`, `ecf41bdd6ee5d6bf34502e78a8b61f8ccd8ed091`, `944aa3727b325bafd9679a3aaadd9979a3e2049c`, and `72c1848e41f9c512736dbb6905888507dba24617`.
- One intermediate CI run found the CLI importing a sensitive-memory utility that exists only in the MTS package, not Identity Core. Replaced it with the new Identity Core utility and reran the full suite.
- Exact code head `72c1848e41f9c512736dbb6905888507dba24617`: Verification platform CI run `47638193870` passed; Identity GitHub-hosted staging runtime smoke run `47638198453` passed.
- These commands make real-provider qualification executable; no actual customer identity/account-security provider has yet been run through them. Gate 2 remains open pending real isolated-provider reports, cross-instance/restart evidence and outage/recovery review.
- No backend deployment, provider activation, database, secrets, AWS or Cloudflare configuration was changed.


## 2026-12-06 — metadata/OAuth and signing provider CLI hardening

Branch: `integration/dii-mts-unified-pr`; PR #141 remains open/draft/unmerged. Implementation commits:
- `3e6070b9eb664ec704b4be77aa1f78e8e3168f5d` — metadata CLI pre-import safety gates, tenant-bound synthetic identity/client validation and optional provider cleanup.
- `8b5eecf9c8e09e140ef75de8d0cf61368e0f91d5` — signing CLI pre-import safety gates and explicit tenant/key namespace.
- `3f65fbe9a99224362e852eba0730af1d8cdcd0b4`, `3a88867ef67fa281c3fc9035bbd46b9eeb971c89`, `92f59472ab3b35a46924839781512d2e7590bfcf`, `997a3b63387a3a5db763f573bfe7b9ee28b5a975`, `591568120b9d7c2ef1ccd0a9ee0d5ab6fbeec2dc`, `8d58986efdb9f1784ba48e53158bfda4c1d7ed83` — signing namespace binding, CLI isolation tests, metadata CLI regression alignment and test fixes.
- `4ddd7bb81da7c01318a39c55ca1ae78764044634` — signing CLI output line-ending correction.
- `ef9af293a7656eb8ce5dfc3b21849cb79d3ed2c4`, `422ea798287ce366b46f0d128fdbad12c6e52347` — provider conformance and roadmap documentation.

Metadata CLI now requires staging/test, explicit write authorization, an absolute trusted provider module path, reserved `mdi-conformance-*` tenant, tenant-bound encoded synthetic identity and dedicated `mdi_app_conformance_*` client before provider import. Signing CLI requires staging/test, explicit synthetic signing and rotation authorization, absolute provider module path, reserved tenant and exact tenant/key-namespace match before provider import. Both support optional provider cleanup. Tests assert invalid gates do not load provider modules.

Latest implementation-head Verification platform CI run `47640411699` was pending when recorded (push event); no passing result is claimed for this head yet. Earlier exact head `7b1ae3772381848967abb28bcf08ac4f7005de37` passed Verification platform CI `47638330332` and staging smoke `47638330330`. The latest CLI changes are source-only; no provider was activated and no deployment/infrastructure was changed.

Remaining Gate 2 work: run metadata and signing commands against actual customer-selected isolated providers; prove metadata durability/restart and cross-instance concurrency; verify non-exportable KMS/HSM custody, rotation overlap, revocation, outage and recovery. A synthetic fixture or green CI is not provider qualification.

## 2026-12-06 — Cloudflare Access assertion and MTS parser readiness hardening

### Implemented
- Hardened DII AWS workload OIDC Access assertion validation: canonical base64url JWT segments, strict UTF-8 decoding, exact RS256/JWT header allow-list, exact Cloudflare Access issuer and application audience, required subject and issued-at, expiry/not-before checks, RSA signature length matching the selected key and cryptographic signature verification. Missing subject/issued-at and malformed signatures are rejected.
- Hardened the workload signing-key file boundary: open without following symlinks, require a regular bounded file (maximum 16 KiB), owner UID and exact owner-only mode 0400/0600, and clear the read buffer even when key parsing fails.
- Exported the MTS trusted AF_UNIX parser-socket validator and reused it in readiness. Readiness now verifies socket ownership/mode and the real, non-writable parent directory exactly as the parser execution path does; an unsafe directory reports unavailable rather than ready.
- Added regression tests for missing Access JWT claims and unsafe parser socket directories.
- Updated OIDC relay documentation and customer signing-provider CLI environment documentation.

### Commits
- 8af757005de1dbfeb6f8e68d193988a77567fa76 — strict Access assertion validation and protected signing-key file handling.
- c366fb58f071af36c5eaa8d0faea6562fe497428 — Access JWT missing-claim regression tests.
- 618a278fe485367ac95e692441fb62331a3c5103 — explicit NUL path validation.
- 63d2a6675189b3b72b865c02d35ca939e2a09e23 — shared parser socket trust validator export.
- 6d69889b12d27969afdac347fa4a86b3c90eedb4 — parser readiness uses runtime trust validator.
- 1d138adc98f6ba4550af7ba936424ff98348cb60 — obsolete readiness import cleanup.
- 3277585152b43b39fe05bce6f60b1d26254085fc — unsafe parser directory regression test.
- 51429388625d205dd2567b4f9b047b2e02e58293 — corrected a duplicate test identifier found by CI.
- 04a60169c9460b8164ef4b75077dadf482d81f58 — signing provider namespace documentation.

### Validation
- Intermediate Verification platform CI run 47640716967 exposed a test-module syntax error caused by a duplicate local variable name in the new Access JWT tests; the issue was isolated to the test fixture, corrected in 51429388625d205dd2567b4f9b047b2e02e58293, and re-run.
- Exact code head 51429388625d205dd2567b4f9b047b2e02e58293 passed Verification platform CI run 47640816197 and Identity GitHub-hosted staging smoke run 47640816193.
- CI passed Identity Core tests, service typecheck/tests, MTS production-image isolated runtime qualification, container/Compose validation, SDK/CLI, DII/MTS SDK typechecks, parser seccomp x86_64/aarch64, secret/dependency/SBOM checks and the production-release-gate check. Staging smoke passed synthetic provider HTTP/runtime checks and first-party PostgreSQL account-security integration.
- A later documentation-only commit 04a60169c9460b8164ef4b75077dadf482d81f58 records the required signing namespace; exact-head checks for this docs-only head have not yet been run.
- These are code and synthetic test results only. No live Cloudflare Access application, AWS workload OIDC configuration, KMS/HSM provider, MTS host, Worker, tunnel, DNS, secret or deployment was changed. Real provider and live-host qualification remain open.

## 2026-12-06 — distributed limiter independent-client test and MTS dynamic-loader guard

### Implemented
- Rate-limiter conformance now requires two distinct client instances created by the same customer provider factory and connected to the same backing authority. Concurrent login and password-reset requests alternate between clients; both clients must report healthy and the shared subject/IP thresholds must remain atomic.
- Added regression coverage proving that a missing second client fails and two clients backed by separate in-memory stores fail the shared-atomicity check.
- Hardened the rate-limiter CLI to require an absolute trusted provider module path and validate the reserved synthetic tenant/subject before importing provider code. It initializes and closes both clients when supported.
- MTS no-persistence guard now rejects non-literal dynamic import/require expressions and createRequire calls, in addition to static imports and lockfile/package dependency checks.
- Updated provider-conformance documentation to distinguish independent-client checks from the still-required separate-process/restart/failover qualification.

### Commits
- 606eb6d6282628b50572c14e7b7b06691d4976d0 — require independent rate-limiter clients in the runner.
- 9ebe5ed1fbd8243b9b54770428261c7ca303719f — instantiate two clients and harden CLI pre-import checks.
- 1110a5aa2f9d43a517fe4452c02ce8b8606c1a3b — update independent-client unit fixtures.
- f14d809ec896a18b4731a87c4121265643a03e5d — CLI tenant pre-import isolation tests.
- c87f83cad334d06975f85ef1fed67fd98ae9db6b — missing-client and independent-store regression tests.
- 3edbaa798c617f46d0c9b406c4600338482a57cb, 38cc3552b22d8eb8be27912c79bc11df57f78a51 — dynamic module-loader detection in the MTS no-persistence guard.
- 21dc7154290790b44ebc0c12fd51f12bea57f552 — conformance documentation update.

### Validation
- The intermediate CI attempt on code head 38cc3552b22d8eb8be27912c79bc11df57f78a51 was cancelled by workflow concurrency after a newer branch update. The exact current branch head 21dc7154290790b44ebc0c12fd51f12bea57f552 then passed Verification platform CI run 47641353738 and staging smoke run 47641357575.
- CI passed Identity Core, service typecheck/tests (including the no-persistence guard), MTS production-image isolated qualification, container/Compose, SDK/CLI, both SDK typechecks, parser seccomp on x86_64/aarch64, secret/dependency/SBOM and the production-release-gate checks. Staging smoke passed synthetic provider runtime/HTTP and first-party PostgreSQL account-security integration.
- This does not establish true cross-process durability, provider restart/failover or a real customer rate-limiter pass. No customer provider, AWS/Cloudflare resource, database, secret, IAM policy, host or deployment was activated or changed.


## 2026-12-06 — WebAuthn MFA login and cross-process rate-limiter qualification

### Implemented
- Added customer WebAuthn provider conformance runner and guarded CLI: `npm run conformance:webauthn`. It requires staging/test mode, explicit synthetic-write authorization, an absolute trusted fixture module, reserved synthetic tenant/subject and fixture tenant binding.
- The WebAuthn runner exercises challenge expiry, tenant/subject binding, invalid registration and assertion vectors, concurrent single-use registration/disablement, replay rejection and session revocation. Customer provider remains responsible for cryptographic origin, RP ID, attestation/signature, user-verification and authenticator-counter enforcement.
- Completed delegated customer MFA login: customer `authenticate()` may return a bounded MFA challenge; the HTTP API issues no session cookie until the customer account-security provider validates TOTP or WebAuthn and returns a session. The adapter validates session format/timestamps, verifies the identity remains active and revokes a session if the identity is no longer active.
- MFA login and enrollment/disable endpoints accept bounded WebAuthn payloads (64 KiB request cap); ordinary API JSON remains at the smaller default limit.
- Added tests for the delegated login challenge, WebAuthn assertion forwarding, session issuance, inactive-identity revocation and redacted HTTP telemetry.
- Added first-party recovery-code regression coverage proving recovery codes are stored as SHA-256 verifiers and can only be consumed once across distinct login challenges.
- Rate-limiter conformance now runs two independent OS worker processes, tests atomic subject/IP limits across them, then replaces one worker and verifies a subject counter survives process restart.

### Validation
- Exact branch head `1a89cdda497c485011920a5af48151d125cb77be` passed Verification platform CI run `47643667783`, including Identity Core, service typecheck/tests, MTS isolated runtime qualification, Compose/container validation, SDK/CLI, both SDK typechecks, parser seccomp on x86_64/aarch64, SBOM/dependency/secret checks and the production-release gate.
- Exact-head staging smoke run `47643667775` passed synthetic provider runtime/HTTP smoke and first-party PostgreSQL account-security integration.
- The initial CI attempt exposed three test-fixture mismatches (session-expiry comparison, CLI JSON line ending and an updated typed-MFA assertion); these were corrected before the passing exact-head run.
- CI and staging smoke are synthetic repository/runtime evidence. No actual customer WebAuthn, rate-limiter, identity, metadata or signing provider was qualified. No host failover, multi-region recovery, provider backup restore or independent external security assessment was performed.
- No backend deployment, provider activation, merge, AWS/Cloudflare mutation, DNS/tunnel change, secret or IAM change occurred.


## 2026-12-06 — delegated recovery, account deletion and WebAuthn completion

### Implemented
- Completed customer-owned MFA login flow: provider authentication can return a bounded MFA challenge; the HTTP API issues no session cookie until the account-security provider validates TOTP/WebAuthn and returns a customer-owned session.
- Added guarded WebAuthn provider conformance command `npm run conformance:webauthn` with registration/assertion negative vectors, expiry, tenant/subject binding, concurrency, replay and session-revocation checks.
- Customer MFA enrollment now safely passes a bounded, unique set of recovery codes to the user after successful provider confirmation. Delegated login accepts a `recovery_code` proof and delegates atomic one-time consumption to the provider.
- Extended account-security provider conformance with recovery-code verifier-storage, tenant-binding, concurrent-consumption and replay checks.
- Added delegated customer account-deletion adapter: tenant-bound request, exact 30-day scheduling validation, current-MFA step-up, password+MFA cancellation, active-identity verification, recent-session validation and revocation of invalid sessions. The customer provider owns deletion blockers, retention/finalization, atomic credential verification and old-session/refresh-token/grant revocation.
- Account-deletion HTTP paths accept bounded WebAuthn proof payloads. First-party deletion remains on its separate PostgreSQL authority and continues to reject unsupported WebAuthn step-up rather than silently treating it as TOTP.
- Added first-party recovery-code tests for SHA-256 verifier storage and atomic one-time use; added delegated account-deletion adapter and HTTP route tests.
- Rate-limiter conformance now runs two separate OS worker processes against the same configured authority, checks atomic subject/IP thresholds, replaces one worker and verifies subject-counter survival across process restart.

### Validation
- Exact code head `8e7ba40251d89bbf9f2999052f3eb7605eef19ab` passed Verification platform CI run `47644892740`, including Identity Core tests, service typecheck/tests, MTS isolated runtime qualification, Compose/container, SDK/CLI, both SDK typechecks, parser seccomp x86_64/aarch64, secret/dependency/SBOM and production-release-gate checks.
- Exact-head staging smoke run `47644892741` passed both synthetic provider runtime/HTTP smoke and first-party PostgreSQL account-security integration.
- CI evidence is synthetic/repository validation. No real customer identity, metadata/OAuth, signing/KMS/HSM, rate-limiter or account-lifecycle provider has been qualified. No real host/region failover, backup/restore, independent security assessment or legal acceptance was completed.
- No backend deployment, provider activation, merge, AWS/Cloudflare mutation, DNS/tunnel change, secret or IAM change occurred.

## 2026-12-06 — customer provider adapter implementation batch

- Consolidation PR: #141 (still draft/open; not merged).
- Provider implementation source head: `1c3b7f33a42e6c01ae55b13f97ada0c11554e543`.
- Exact-head Verification platform CI run: `47653555359`; identity-core, service, SDK, CLI, parser seccomp, MTS isolated runtime, container/Compose and secret/dependency/SBOM jobs all completed successfully. The final `Verify production release remains gated` job was queued at this ledger update.
- Exact-head GitHub-hosted staging smoke run: `47653555319` completed successfully, including synthetic provider HTTP/runtime smoke and real PostgreSQL integration tests.
- Prior head `d73d9bdaaf42c8d591197bd86ed38af46da66c5f` completed identity-core tests, service tests, both SDK typechecks/build tests, and secret/dependency/SBOM checks successfully. Its MTS production-image job was cancelled when a newer commit superseded it; this is not exact-head evidence.

### Implemented source

- OIDC authorization-code + PKCE provider: discovery, JWKS/RS256 ID-token validation, state single-use, nonce, userinfo/introspection, encrypted PKCE verifier and upstream access-token storage, customer session verification and revocation. The callback keeps the session token in the HttpOnly cookie rather than returning it in JSON.
- OIDC HTTP authorize/callback routes; password login is explicitly disabled in OIDC mode.
- Interactive, staging/test-only OIDC conformance runner using a loopback callback and reserved synthetic tenant; it verifies the synthetic subject and cleans up the session/identity snapshot.
- Optional customer-owned PostgreSQL metadata adapter: tenant-keyed registries, forced RLS bound to a protected database-role-to-tenant mapping plus transaction-local tenant context, atomic authorization-code/pending-state consumption, refresh-token rotation/replay handling, consent/token revocation, OIDC state/session/identity snapshots, and explicit expiry cleanup. Schema is supplied for customer-controlled application; runtime does not migrate it.
- AWS KMS Ed25519 signer: native SigV4/workload credential chain, tenant/purpose key-tag checks, RAW Ed25519 signing, local signature verification through the managed signer, and rotation to a pre-provisioned next key. No key creation/deletion is performed.
- Redis/Valkey rate limiter: native RESP/TLS client, HMAC-derived tenant/action/subject/IP keys, atomic Lua subject+IP limits, cross-process shared authority and fail-closed behavior.
- Tests added for OIDC provider and HTTP flow, PostgreSQL RLS/atomic state, AWS KMS signing/SigV4, and Redis RESP/Lua behavior.

### Main files

`apps/identity-core/src/oidc-authorization-code-provider.mjs`, `apps/identity-core/src/postgres-customer-metadata-store.mjs`, `apps/identity-core/src/customer-metadata-store.mjs`, `apps/identity-core/src/aws-kms-signing-provider.mjs`, `apps/identity-core/src/redis-account-security-rate-limiter.mjs`, `apps/identity-core/src/index.mjs`, `apps/identity-core/src/http-server.mjs`, `apps/identity-core/sql/customer-metadata-store.sql`, `apps/identity-core/scripts/run-oidc-authorization-code-conformance.mjs`, `apps/identity-core/test/managed-provider-adapters.test.mjs`, `apps/identity-core/test/oidc-http-routes.test.mjs`, `apps/identity-core/test/postgres-integration.test.mjs`, `docs/providers/DII-CUSTOMER-PROVIDER-ADAPTERS.md`.

### Remaining gates

- No real customer IdP, customer database, AWS KMS key, or Redis/Valkey endpoint has been supplied or activated. Unit/integration tests do not qualify those real services.
- Run the OIDC interactive conformance runner with an approved synthetic staging account; run the existing metadata, signing and rate-limiter conformance commands against isolated customer staging resources.
- Obtain independent security/privacy review, operational recovery/rotation evidence, legal/privacy acceptance, and explicit written production authorization.
- No AWS/Cloudflare/IAM/DNS/secret mutation, provider activation, paid resource, deployment, merge, or original-PR closure was performed in this batch.
- DII remains database-optional; PostgreSQL is customer-owned and opt-in. MTS remains stateless and database-free.


## 2026-12-07 — MTS zero-persistence scanner hardening

### Implemented
- Hardened the MTS source scanner's parser-socket cleanup exception: the exception remains limited to the designated parser module and now requires explicit lstatSync, socket-type, process-UID and owner-UID checks before unlinking.
- Added regression cases for missing ownership/type checks and incorrect module/function scope.
- Extended source scanning to reject computed filesystem mutation calls (including quoted property access), Deno file mutation APIs, Bun file writes, and browser Origin Private File System writable capabilities.
- Added regression tests for these alternate persistence paths. No MTS runtime persistence, database, cache, queue, infrastructure or deployment was introduced.

### Exact-head validation
- Commit 4af7a0324da2d5030cc01a585feabf17e0993510 passed Verification Platform CI run 47891277906 (all 12 jobs successful) and staging runtime smoke run 47891277918 (both jobs successful).
- The additional scanner coverage was committed in fa5ce472091c96299976b63ed6d2224e51ca48e3 and fc110daea5d4c26e4c5e9f6aa2e030e4f83e8127. At this ledger update, no workflow run or combined status had yet been returned for the latest source head fc110daea5d4c26e4c5e9f6aa2e030e4f83e8127; its CI remains unverified.
- No independent security approval, merge, production deployment, provider activation, Cloudflare/AWS mutation, secret or IAM change occurred. PR #141 remains open and unmerged.


### 2026-12-08 — merged security work and Batch 03 continuation

- Re-fetched GitHub state: consolidation PR #141 is closed and merged (2026-12-07); the historical status text above describing it as open is superseded by this dated correction. The consolidation commit integrated the reviewed DII/MTS work selectively; its merge does not satisfy independent production assessment, provider qualification, privacy/legal acceptance or production authorization.
- PRs #168, #169, #170 and #171 are now closed and merged to `main` on 2026-12-08. Their merged capabilities are password-reset password-reuse protection, database-free delegated identity lifecycle coverage/staging safeguards, trusted provider-module loading, and MFA enrollment TOTP replay protection. Re-fetch exact merge commits and CI before relying on them in a release evidence statement.
- Current `main` at the start of this continuation was `0e4af1797ce9c04a70809a89703fe86d6699ab9b`.
- Batch 03 source review found B03-011: the delegated identity-ID decoders did not reject encoded control characters consistently with the identity-ID constructor. Fix and regression tests were opened in PR #172 (`security/dii-reject-control-character-subjects`). Initial source commits: `7f8d1a9a1aa2947fc27afb28a9fd7928f81aeb36`, `7032a3465727fc10188a21027948fa4f667b11cb`, `cee8534f6bf3bd00d41d34337ba8d33261dd349a`, `e6986fbd445977d93ea7e3220a515628d0d37cd0`; decoder follow-up `a49f75edaa9bc30374212d500a36fa39557479df`.
- PR #172 awaits exact-head CI and review. No tests are claimed locally. No database, infrastructure, secret, IAM, Cloudflare, MTS runtime, TradeMate resource, provider activation or deployment was accessed or changed.
- Remaining Batch 03 work includes systematic authentication/session edge cases, tenant and organisation authorization negative tests, OAuth/OIDC and federation race/revocation coverage, HTTP request and logging hardening, and customer-provider security semantics. Batch 03 is not accepted or complete.


### 2026-12-08 — Batch 03 OIDC claim-validation continuation

- PR #172 merged at `183d3e0a2f315a821e87051f7504f7514e8e2ea7`; B03-011 is remediated on main. The earlier entries saying PR #172 awaited CI/review are historical and superseded by this disposition.
- Continued review of the built-in OIDC authorization-code provider and its customer metadata state adapter. Confirmed the PostgreSQL adapter converts session expiry seconds to milliseconds; the suspected session-expiry unit mismatch was not a defect and was not changed.
- Identified B03-012: the built-in OIDC ID-token verifier did not fully validate the shape of the `aud` claim or reject a mismatched `azp` when a single audience was present.
- Opened implementation branch `security/dii-validate-oidc-audience-claims` from main `183d3e0a2f315a821e87051f7504f7514e8e2ea7`. Added strict audience/authorized-party validation and synthetic RSA/JWKS regression tests. Changes are not merged; exact-head CI/review remain pending.
- No local test execution is claimed. No AWS/Cloudflare/production resources, secrets, TradeMate resources, MTS runtime, provider credentials or paid services were accessed or changed. Database-optional/customer-owned persistence architecture remains unchanged.


## 2026-12-12 — complete DII/MTS route and deployment reconciliation

### Scope and source baseline
- Reconciled the authoritative user scope: Persona sandbox complete; Smile ID excluded; TradeMate first-customer integration is post-launch; dedicated Cloudflare DII signer already configured. No completed integration was repeated.
- Read the canonical architecture, endpoint authority, service-boundary, finalization roadmap and service README records before making documentation changes.
- Audited current `main` at `5335423811f296b81fc1cb4231e227623a027849`.
- Reviewed DII route handling, shared Cloudflare gateway, MTS route handling and production gate, DII signing/email providers, first-party startup configuration, SDK route paths, deployment instructions, current open PRs and issue history.

### Route findings
- DII route families are registered for identity, sessions/MFA, account recovery/email verification/deletion, applications, organisations/memberships, service identities, authorization, OAuth2/OIDC discovery/JWKS/token/consent/revocation/introspection/userinfo, federation and workload OIDC.
- MTS route families are registered for liveness/readiness/parser readiness/verification readiness, product catalogue/capabilities/versions, verification submission/status and configured callbacks.
- The active shared `metadusk-identity` Worker has distinct `DII_BACKEND` and `MTS_BACKEND` VPC bindings. Gateway source routes root paths to DII and strips `/mts` before forwarding MTS paths. It removes DII cookies across the MTS boundary, preserves bearer authorization, has no cross-service fallback and checks both backends for aggregate readiness.
- DII and MTS SDK paths are consistent with the gateway prefix. The DII SDK is a convenience subset, not a complete mirror of every DII HTTP route.
- Static route wiring is internally consistent and current-main Verification Platform CI run `48981745927` passed 12/12 jobs. This does not prove live AWS backend reachability.

### Cloudflare — all six Workers inventoried
- `metadusk-identity`: active v18 (100%), separate DII/MTS VPC bindings; signer secrets removed from the shared gateway by design.
- `metadusk-dii-signer`: active v2 (100%), configured secret binding names `MDI_SIGNING_KEYS_JSON`, `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`, `MDI_SIGNER_SHARED_SECRET`; no secret values read.
- `metadusk-dii-email-relay`: active v15 (100%). Version 16 uploaded 2026-12-09 with shared Metadusk OIDC issuer configuration is not deployed. Active v15 has no `DII_OIDC_ISSUER` binding. Current source and v16 remain restricted to Resend test sender/recipient; this is not production transactional email.
- `persona-inspector`: active v3 (100%); inventory only, Persona sandbox integration remains user-confirmed complete.
- `trademate`: active v10 (100%); separate TradeMate Worker, not a DII/MTS launch dependency.
- `trademate-staging`: active v137 (100%); separate TradeMate staging Worker, post-launch.
- Cloudflare settings returned no observability configuration for the inspected Workers. The shared DII/MTS entry point is workers.dev; a production custom domain was not verified.

### Runtime and release blockers
- The dedicated signer Worker is configured, but DII runtime `IDENTITY_SIGNER_URL`, `IDENTITY_SIGNER_SHARED_SECRET` mapping and public-key configuration could not be verified because AWS runtime configuration was inaccessible.
- AWS STS identity lookup succeeded, but selected read-only resource inventory calls were denied by an AWS Organizations service-control policy. No live host/container, backend, database, VPC origin, environment or secret-value verification is claimed.
- DII's current production entrypoint refuses to start with `NODE_ENV=production`; keep the guard intact until a reviewed release gate is approved.
- MTS production policy keeps verification execution disabled under the current no-persistence gate. Catalogue and health routes are separate; no provider/country/product activation is implied.
- No successful live HTTP probe was established for the private backends. Cloudflare bindings and CI are not runtime health evidence.

### Pull requests and exact-head checks
- PR #218 head `e9780e68deee6493aabafd98fe4988534c657186`: Verification Platform CI `48985688436`, signer Worker validation `48985688538`, and staging runtime smoke `48985688439` passed. The only approval is on old commit `1849b09f468b52666de2c3978d8f6709d0d5d5fe`; fresh exact-head independent approval remains required. PR remains draft/open/unmerged.
- PR #187 head `f1f07fbe25174ba80254e6235f1b39195be92bed`: legal/privacy drafts only; Verification Platform CI `48833312853` passed; recorded review is dismissed. It remains intentionally untouched and draft.
- Open issues #77 and #182 remain open; external assurance, legal/privacy and production acceptance are not satisfied by internal CI.

### Changes made in this session
- Documentation-only cleanup is being prepared on branch `docs/dii-mts-launch-readiness-2026-12-12` from main `5335423811f296b81fc1cb4231e227623a027849`: new dated launch-evidence record, authoritative scope correction in the launch roadmap, and this ledger entry.
- No service code, route, Worker, AWS resource, secret, IAM, DNS, tunnel, database, provider activation, deployment, PR merge or production data was changed. AWS STS identity lookup succeeded; selected resource inventory calls were denied, and no secret values were retrieved.
- This audit is not a production readiness attestation. Remaining launch blockers and their evidence are recorded in `docs/release/CURRENT-LAUNCH-EVIDENCE-2026-12-12.md`.


### Documentation PR tracking
- Draft documentation PR #219 was opened from `docs/dii-mts-launch-readiness-2026-12-12` at exact initial head `b8fa3ba3e4099bc3591553814c1b6e7fbf3d8e5a`, based on main `5335423811f296b81fc1cb4231e227623a027849`. It contains three documentation files only; no merge or production action is authorized. The live PR metadata is authoritative for the latest branch head and check state.


## 2026-12-17 — DII–MAS ownership and contract consolidation

**Owner authorization:** The repository owner explicitly authorized merging any PR needed to continue this work. This authorization was used for the focused DII and MAS PRs listed below. It did not authorize production deployment, infrastructure changes, provider activation, secret/IAM changes, or changes to MTS/TradeMate.

### DII PRs merged to main

| PR | Source head | Merge commit | Exact-head CI evidence | Result |
|---|---|---|---|---|
| #271 MIS metadata provider socket / MAS credential ownership | `de89786680c4af289bc6d3522c7caed8f307fbef` | `1e4bede2ccb82e12640aa4db7b0579ef994cbbf2` | `50052088951`, `50052088945`, `50052088828`, `50052088918`, `50052089089` — all success | Merged |
| #272 six-profile launch gate / no fourth mandatory authority | `d6d4a2ec56a2f90260b8527295df1c59b7f08218` | `8d884c74bbcbbaf47e313f6b7d72bade30a59d2a` | `50102947400`, `50102947483`, `50102947571`, `50102947415`, `50102947443` — all success | Merged |
| #273 DII–MAS integration execution plan | `d2504775ba7ad20b17d4793c34d6e221c34cffe8` | `fb11b85c386135381c5ab9f25b9451c6c585730f` | `50106358066` — success | Merged |

All three DII PRs were open and mergeable at merge time. The review API returned no review submissions for #271, #272 or #273; no independent human security review is claimed. Merge authorization came from the repository owner. CI success is not launch qualification.

### MAS PRs merged to main

| PR | Final source head | Merge commit | Exact-head CI run | Result |
|---|---|---|---|---|
| #2 ownership charter and initial credential foundation | `0cc9fc244235aa3986f3bb4410a8949aeee06f3d` | `0963fe3dcaddfcf2a2a89fbf4fb4deaa87f711ab` | `50062350155` — success | Merged |
| #3 monorepo/workspace layout | `505c809dae7e2fbcc578b9d751ae25fa056a5834` | `131e262215e0a6a620fd7002853570e375c74711` | `50107800765` — success | Merged |
| #4 MAS runtime boundaries | `842792ffd8310f5cb07efe89a831726d9876df73` | `70696d14c0c191ad04edba1016e66c66d0221589` | `50107982979` — success | Merged |
| #5 DII–MAS logical contract v0.1 | `c5375c42d7ae952dc9147aa86392479c2c71478e` | `9ebf2e397382b9058d3ee5992a37dce88e939398` | `50108143388` — success | Merged |
| #6 MAS persistence/authentication foundations | `e5b4b96c4bbdc7ce3d0c58612bacbd1bff4c7ce7` | `85f122462cf59d1a4011716623270afddea2bc1b` | `50108323997` — success | Merged |
| #7 correct credential-free registration sequence description | `56459dc61f1cd2d88b71d2e171ef813b300df38e` | `4a39079e70ba391d5972a708e3e6fd6c3e2b2226` | `50109111423` — success | Merged |

MAS PRs #2–#6 had no review submissions returned by the review API; no independent human security review is claimed. The owner authorized the merges. PR #7's first workflow run `50108975120` failed because a test searched the entire schema definition, including its explanatory description, for the word `verifier`. The test was corrected to inspect the schema's allowed properties only; exact-head run `50109111423` then passed.

### Stack reconciliation

PR #2 was squash-merged. The dependent PR #3 branch was rebuilt on the resulting main commit so the PR diff contained only the monorepo-layout delta; its exact rebuilt head passed CI before merge. PRs #4, #5 and #6 were each rebuilt on the then-current main after their predecessor merged. Their final heads and exact-head workflow runs are recorded above. No merge used an explicit branch-protection bypass.

### Current main heads and merge-commit CI

- DII `main`: `fb11b85c386135381c5ab9f25b9451c6c585730f`; merge-commit Verification Platform CI run `50107264409` — success.
- MAS `main`: `85f122462cf59d1a4011716623270afddea2bc1b`; merge-commit MAS core verification run `50108441053` — success at the time of verification.

### Follow-up DII contract-validator PR

- PR #274, branch `feat/dii-mas-registration-contract-validator`, head `8b05e2f8b2cef06e4f49f8e111cf0074d05f66dd`, based on DII main `fb11b85c386135381c5ab9f25b9451c6c585730f`.
- Adds a pinned copy of the MAS-owned v0.1 schema from MAS commit `4a39079e70ba391d5972a708e3e6fd6c3e2b2226`, blob `2712c4102e2e54a75edf805489ae6947c6d01ae1`; a local validator for the schema keywords used by that snapshot; and negative/positive tests for registration and response privacy semantics.
- The validator is pure local validation only. It does not expose a route, authenticate MAS, establish message integrity/replay protection, provide durable idempotency, or write identity state. It does not qualify any launch profile.
- Exact-head CI had not yet been returned at the time of this ledger update. Do not claim the PR passes until the workflow completes successfully.

### Remaining blockers and non-actions

- The MAS-to-DII service identity, authenticated transport, message integrity, audience/freshness and replay protection contract remains unapproved. No trusted registration endpoint or runtime adapter has been exposed.
- DII first-party registration still accepts and hashes passwords through the legacy local identity service on `main`; this remains an ownership mismatch until the coordinated migration is implemented and tested.
- The six-profile launch gate remains unqualified; standalone:first-party remains blocked by the missing approved durable identity-state design. No hidden KV/DO/R2/process-memory state authority was introduced.
- MAS still has no production persistence adapter, public authentication API, complete MFA/WebAuthn service, session/refresh runtime, token issuer/JWKS runtime or deployed service.
- No AWS, Cloudflare, secrets, IAM, databases, MTS, TradeMate, provider activation, production deployment or production routing changes were made.
- The merges above do not constitute independent security/privacy/legal review or production launch approval.


## 2026-12-17 — MAS–DII trusted service-channel decision proposal

- Re-read the repository working instructions and canonical architecture/launch records before this documentation-only change. Re-read the DII identity-core README, DII–MAS execution plan, DII credential ownership contract, MAS integration contract and MAS-owned v0.1 message schema.
- Verified DII main at `65d1f29e0977c015678fc084b00aff0edf603261`. Verification Platform CI run `50110228752` completed with conclusion `success`; all jobs, including Identity Core tests, service tests/typecheck, SDK/CLI, security/SBOM, parser isolation and container/Compose checks passed.
- Added `docs/architecture/DII-MAS-TRUSTED-SERVICE-CHANNEL-DECISION.md` on branch `docs/dii-mas-trusted-channel-decision` (documentation proposal only). It compares mTLS, signed HTTP messages and cloud workload signing; proposes layered mTLS plus signed messages as the candidate for review; defines the threat model, conceptual signed envelope, registration idempotency/replay constraints, fail-closed requirements and approval checklist.
- No transport mechanism is selected or approved. The proposal does not invent endpoint paths, issuer, algorithms, key store, freshness durations, cloud topology or persistence authority. It explicitly prohibits a new mandatory replay store or hidden state authority.
- No runtime code, MAS repository, MTS, TradeMate, AWS, Cloudflare, IAM, secrets, keys/certificates, database, provider activation, deployment or production route was changed. No independent security review is claimed.
- Next gate: owner/security approval of one trusted service-channel profile and its key lifecycle before any MAS–DII endpoint or adapter is implemented. DII registration and authentication migration remain blocked pending this decision and the selected identity authority's atomic idempotency capability.


## 2026-12-17 — Owner approval of layered MAS–DII service channel

- Owner approved layered mTLS plus HTTP Message Signatures for implementation, subject to mandatory independent security review before production use.
- Updated `docs/architecture/DII-MAS-TRUSTED-SERVICE-CHANNEL-DECISION.md` to record the approval and standards baseline: RFC 9421 HTTP Message Signatures plus RFC 9530 `Content-Digest`, over mandatory TLS. RFC 9421 requires application-specific coverage, correct key/algorithm context, freshness checks and replay controls; RFC 9530 digest must be recomputed against received content.
- The approval does not select the cryptographic algorithm, service identity naming, certificate authority, KMS/HSM, key custody, clock-skew/freshness values, endpoint paths, cloud topology or persistence provider. Those remain gates; implementation must use injected interfaces and fail closed until configured.
- PR #275 workflow `50111351506` completed successfully on head `98d673bb2a8e1031de4576770cc3d0732458747b`; all jobs passed, including Identity Core, service tests, SDKs, parser isolation, container/Compose and production-release gate. PR remains a draft pending follow-on implementation/review sequencing.
- No keys/certificates, secrets, IAM, AWS, Cloudflare, databases, deployment, MTS or TradeMate changes were made. No independent security review is claimed.

- MAS PR #8 (`Record approved layered DII trusted channel`) merged after its unit-test check passed: merge commit `389431d17acba05c656b2bf820034a7bed42cbd7`. It aligns the MAS runtime gates and DII integration contract with the approved mTLS + RFC 9421/RFC 9530 profile while retaining unresolved algorithm, PKI, key-custody and topology gates. No MAS runtime implementation or deployment was included.


## 2026-12-17 — Owner approval of Ed25519 for MAS–DII HTTP signatures

- Owner approved Ed25519 as the initial HTTP Message Signature algorithm after reviewing the RFC 9421 algorithm registry and AWS KMS compatibility evidence. The approval is restricted to RFC 9421 application-level HTTP signatures; it does not select mTLS certificate algorithms, TLS cipher suites, certificate issuer/trust roots, key custody/KMS/HSM, service identity names, freshness values, proxy topology or deployment.
- Updated the trusted service-channel decision record to pin RFC 9421 algorithm identifier `ed25519` as the sole initial algorithm. Runtime algorithm negotiation, fallback and downgrade are prohibited. The signer/verifier and peer-certificate dependencies remain injected and fail closed when unconfigured.
- Rechecked DII PR #275: exact head `ed2de663be4d48561731772f25889eec2c380fb2`; Verification Platform CI run `50112293638` completed successfully, including Identity Core tests, service typecheck/tests, SDK/CLI, secret/dependency/SBOM checks, parser isolation, container/Compose validation and the production-release gate. Review submissions and inline threads returned empty; no independent review is claimed. PR #275 remains open/unmerged pending this decision update and review.
- MAS PR #8 is already merged at `389431d17acba05c656b2bf820034a7bed42cbd7`; a corresponding MAS follow-up is required to record the Ed25519 algorithm pin.
- No runtime code, keys/certificates, secrets, IAM, AWS, Cloudflare, databases, deployment, MTS, TradeMate, provider activation or production routing changed. Independent security review remains mandatory before production use.


## 2026-12-17 — Ed25519 profile CI completion and RFC 9421 library assessment

- DII PR #276 branch `docs/dii-mas-ed25519-signature-profile`, exact head `e35c5af6facf38555d553069d139aa051bfd849c`: Verification Platform CI run `50112949120` completed successfully. All 12 jobs passed, including Identity Core, service typecheck/tests, SDKs, CLI, parser isolation on x86_64/aarch64, container/Compose, MTS isolated runtime qualification, secret/dependency/SBOM and production-release gate. PR #276 is marked ready for review; review submissions and inline threads were empty at the last check. It remains open/unmerged. This is CI evidence, not independent security review.
- MAS PR #9 branch `docs/mas-ed25519-dii-channel-profile`, exact head `f2d5b00731028d850de6c81629ab5112e639a263`: MAS core verification run `50113033753` completed successfully (unit-tests). PR remains open; no independent review submissions or threads were returned.
- MAS PR #10 branch `docs/mas-http-signature-library-assessment`, exact head `9a4acbd64ad6a5a04b11cdd00818db0851cab5e2`: MAS core verification run `50113762687` completed successfully (unit-tests). PR #10 remains a documentation-only assessment and is not merged. It selects `@misskey-dev/node-http-message-signatures@1.1.3` for isolated interoperability testing only, not as a runtime dependency or production-approved library.
- Library assessment compared the Misskey-maintained RFC 9421/RFC 9530 implementation with Cloudflare `http-message-sig` and PEAC `@peac/http-signatures`. Candidate wrapper requirements include RFC 9421-only API use, exact Ed25519 allowlisting, SHA-256 Content-Digest over raw bytes, signed request/response binding, injected trust/key providers, and no invented replay store. The package and dependencies still require source/dependency review and independent security review.
- No runtime code, dependency, lockfile, API path, endpoint, freshness value, replay store, key provider, certificate, service identity, KMS/HSM, database, secret, IAM, AWS, Cloudflare, deployment, MTS or TradeMate change was made. DII zero-database, six-profile gate and MIS storage-only boundary remain intact.

## 2026-12-17 — six-profile registration authority and MAS idempotency source audit

- Audited current DII `main` at `650fa670f26e2f065ceb63c6236a8bba7fd32e13`, after re-reading the canonical architecture/operating-mode records, endpoint state-authority matrix, service boundaries, launch roadmap, repository instructions, Identity Core README and provider contracts.
- Added `docs/architecture/DII-MAS-REGISTRATION-AUTHORITY-READINESS-AUDIT.md` and corrected `docs/architecture/DII-STORAGE-MODE-CONFORMANCE-RUNNER-INVENTORY.md` on branch `docs/dii-registration-authority-mapping-audit-2026-12-17`. This is documentation-only; no runtime implementation or test behavior changed.
- Key correction: the existing delegated `identity-registration-delegation` conformance check only proves DII rejects shadow registration. It does not exercise the customer's own create-and-read registration flow, although the current evidence normalizer maps it to shared `identity.registration` for delegated authority.
- The portable first-party conformance script exists, but the current process-backed matrix registry, cell runner allow-list and evidence normalizer do not wire or consume a `portable-identity` runner. The inventory's earlier statement that this evidence was mapped into the matrix is ahead of the executable code on the audited main revision.
- The portable script exercises proofed portable credential issuance and lifecycle, but it does not test MAS v0.1 `registrationRequestRef` exact retry, changed-content conflict, concurrent duplicate reservation, restart recovery or cross-instance atomicity. The portable authority's `registerCredential` / `idempotencyKey` contract is not the same message or registrar operation as MAS v0.1 person identity registration.
- Customer delegated provider contract v2.0.0 has no registration method; DII intentionally rejects delegated registration. Native first-party registration remains password-bearing in the built-in service/route and does not invoke a credential-free MAS registrar. MIS remains metadata-only and does not own identity registration. MAS's registrar remains an injected port and its credential repository has no approved production persistence adapter.
- Result: source audit found no profile (0/6) with evidence of the MAS v0.1 atomic `registrationRequestRef` contract. This does not assert that customer systems cannot implement registration; it records that current DII/MAS routes, contracts and runners do not prove it.
- Re-fetched DII PR #277 at head `06e878be381dcfc3363ca705b6624b93c8f5e0a3` and MAS PR #11 at head `388398a8d13f97ace60a4b2cca0e037a51a3f81d`. Both remain open/unmerged. Review submissions and inline threads were empty for both at this check; no independent review is claimed.
- Follow-up sequence is recorded in the new audit: define each profile's registration authority; qualify customer-side delegated create/read; define a credential-free first-party registrar; implement atomic tenant/client/request-reference reservation and replay recovery inside the selected identity authority; add actual profile-specific runners and MAS durable credential adapter; then execute all six cells. No new state authority is selected.
- No endpoint, route, transport, persistence adapter, replay store, database, cache, KV/DO/R2 state, production configuration, AWS/Cloudflare/IAM/secret, MTS, TradeMate or deployment change was made. No PR was merged. No tests were run because the changes are documentation-only; exact-head CI and independent review remain pending.

### Portable standalone authority ownership clarification — 2026-12-17

- Followed the portable runtime composition beyond the conformance script. `createPortableIdentityRuntime()` requires an external durable portable-identity authority for credential status, atomic challenge consumption, recovery, revocation, audit receipts, privacy operations and OAuth/OIDC state; it separately requires an external audit-checkpoint witness for consistency and rollback-resistant checkpoint progression.
- This means the portable runner is not a passive test fixture. Wiring it into standalone/first-party would make that profile depend on two external stateful services. The current owner-approved architecture records do not explicitly select this topology or reconcile it with the no-fourth-authority constraint.
- Expanded the registration readiness audit to record this as a separate ownership/architecture gate. The portable runner must remain unregistered until the owner explicitly approves authority owners, state scope, failure/recovery, privacy/retention, trust roots and operations.
- Even if the portable topology is approved, its `registerCredential` / `idempotencyKey` interface remains distinct from MAS v0.1 person registration and `registrationRequestRef` semantics.
- This is a documentation-only clarification. No runtime, persistence, provider, infrastructure or deployment change was made. PR #278 remains draft/open and requires independent review.

### Architecture precedence correction — superseded DII-operated state authority — 2026-12-17

- Rechecked the repository history rather than relying on the older ADR's status line. `docs/architecture/ADR-DII-METADUSK-OPERATED-STATE-AUTHORITY.md` was added by commit `7412fd3b6b4d02b5419f1fd3bf9d1b641977f82d` (2026-12-16) and proposed a DII-operated Cloudflare Durable Object/SQLite state plane plus AWS DynamoDB/S3 audit witness.
- The later merged PR #272, merge commit `8d884c74bbcbbaf47e313f6b7d72bade30a59d2a`, explicitly supersedes that standalone proposal. It establishes the no-fourth-mandatory-authority boundary and excludes DII-managed Durable Object/SQLite, KV, R2 and equivalent hidden persistence from standalone.
- The older ADR's “Approved for implementation” status is therefore stale and must not be treated as current authorization. Its Worker source and Wrangler configuration remain in the repository but are not approved standalone dependencies or conformance evidence; do not connect, deploy, reactivate or wire them into the six-profile matrix.
- Updated the registration authority readiness audit and runner inventory on PR #278 to make this precedence explicit. No runtime, state, endpoint, infrastructure, AWS/Cloudflare, IAM, secret, MTS, TradeMate or deployment change was made.
- `standalone:first-party` remains unqualified. No fourth authority is selected. If full parity cannot be achieved inside the controlling boundary, return the contradiction for an explicit owner decision rather than implementing the superseded ADR.
- Also marked `docs/architecture/ADR-DII-METADUSK-OPERATED-STATE-AUTHORITY.md` as superseded at its status header while preserving its historical proposal text; the later PR #272 decision is now explicit at the source document, not only in the audit.

### Portable first-party runtime source qualification — 2026-12-17

- Audited `portable-identity-runtime.mjs`, its HTTP authority adapters, the credential authority contract, portable credential service and synthetic runtime tests on `main`.
- The portable first-party runtime requires two distinct remote durable state authorities: a credential/identity authority with 30 operations and lifecycle/OAuth/audit/privacy guarantees, plus an independently durable rollback-resistant audit checkpoint witness using read/advance atomic compare-and-set. Both have separate HTTPS endpoint/token configuration and mandatory readiness/health checks.
- The runtime additionally requires a managed signing-key store, external proofing verifier and WebAuthn/passkey holder-proof verifier; none is thereby selected or production-qualified. Synthetic tests validate composition/fail-closed behavior only, not provider guarantees.
- This topology has not been reconciled with the later merged PR #272 no-fourth-mandatory-authority boundary. Keep it disconnected and do not count it as standalone first-party conformance evidence. Do not collapse the independent witness, weaken rollback protection, or add hidden persistence without an explicit architecture decision.
- Added source-level qualification and the explicit decision boundary to section 9 of the registration readiness audit. Documentation-only; no runtime, infrastructure, secret, endpoint or deployment change.

### DII–MAS delegated registration applicability finding — 2026-12-17

- Cross-repository source review compared the pinned DII–MAS v0.1 identity registration schema, MAS `IdentityRegistrationService`, DII customer identity-provider contract v2.0.0 and native DII registration route.
- MAS registration creates a MAS password verifier after the injected DII registrar returns a subject. Delegated DII provider contract explicitly keeps password verification, account records and sessions with the customer and rejects DII-side `identityService.register()`; it exposes no create-registration method. The v0.1 message has no authority-model discriminator. The current DII `/v1/identities` route forwards to an injected service and does not invoke the MAS schema validator or signature pipeline.
- This creates an unresolved applicability boundary: invoking MAS registration for delegated principals could create a second password authority. The audit now records first-party-only as the least ambiguous interpretation, but not a binding approved decision; no delegated MAS registration may be implemented until owner approval or a separate customer-authoritative protocol is defined.
- No runtime code, provider contract, schema, endpoint, credential repository, persistence, infra or deployment changed.

### Standalone first-party registration authority conflict — 2026-12-17

- Reconciled the 2026-12-14 owner-approved full storage-mode parity requirement with merged PR #272's 2026-12-16 no-fourth-durable-authority decision.
- Current DII–MAS v0.1 semantics require tenant-scoped atomic idempotency, exact retry recovery, changed-content conflict, duplicate identity detection, and durable lifecycle/revocation. Stateless signing plus holder-held credentials cannot enforce these global concurrent/durable properties without an authority.
- Documented the precise conflict and three owner-decision paths in section 11 of the registration readiness audit. No option is selected. Do not add stateless pseudo-idempotency, hidden persistence, MIS/customer DB fallback, or revive the superseded DO/AWS design.
- Until explicit architecture resolution, standalone first-party registration remains unmapped/unqualified and no registrar route should be wired. No runtime code, schema, provider, persistence, infra or deployment changed.

### Owner approval — durable standalone first-party identity authority direction — 2026-12-17

- Owner approved in principle the direction to introduce a Metadusk-operated durable identity authority for standalone first-party DII. This explicitly amends merged PR #272's no-fourth-authority constraint for that profile only.
- Added `docs/architecture/ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md` with accepted direction / architecture selection pending. Updated section 11 of the registration readiness audit.
- Approval is limited to architecture evaluation and ADR work. No AWS service, database engine, region, topology, schema, endpoint, KMS/HSM, IAM, secret, infrastructure, implementation or production deployment has been selected or authorized.
- The historical Cloudflare Durable Object/SQLite + AWS witness design and portable two-authority prototype remain disconnected and unapproved. Customer-owned DB remains optional; delegated authority remains customer-owned; MIS remains storage-only; MAS remains authentication authority.
- Next: compare transactional relational and conditional-write/key-value candidates, define atomic registration/lifecycle/audit boundaries, threat model, privacy/retention, tenant isolation, backup/restore, DR, residency, cost and operations; obtain independent security review before implementation.
- The standalone first-party runner and six-profile gate remain unqualified pending selected architecture and evidence. No runtime code or infrastructure changed.
- Preliminary database screen added to the new ADR: Aurora PostgreSQL is the leading candidate for detailed validation (not selected), RDS for PostgreSQL is the relational alternative, and DynamoDB is retained as a non-relational challenger requiring proof of access-pattern and transaction fit. The existing DII PostgreSQL migration/integration-test footprint informed the shortlist. No AWS service is approved or provisioned.

### 2026-12-17 — standalone first-party authority architecture refinement

- Re-read the five canonical architecture records in the required order, then AGENTS.md, Identity Core README, portable identity authority contract v1.2.0, first-party account-security provider contract v1.0.0, customer metadata schema and current registration authority audit. Confirmed the existing portable authority contract is broader than the required new registration service and includes a rollback-resistant audit-witness guarantee; do not adopt its two-authority topology by default.
- Reconciled the owner-approved direction with the existing zero-database boundary: DII Identity Core remains database-free and uses a narrow authenticated API to a separately operated Metadusk durable identity-state service. The customer connects no database and does not operate this service. This is a scoped exception for standalone + first-party only, not a fourth customer storage choice.
- Updated AGENTS.md, the DII/MTS operating-mode contract, endpoint authority matrix, MIVC service-boundary document, launch roadmap, Identity Core README, runner inventory and registration readiness audit. Updated the first-party authority ADR with the service responsibility split, AWS database candidate screen, transactional semantics and MAS cross-service recovery gate.
- Candidate screen: Aurora PostgreSQL is the leading candidate for detailed qualification because of the current PostgreSQL migration footprint and RLS tenant-isolation patterns; RDS PostgreSQL is the portability/cost alternative; Aurora DSQL is not leading because current docs say RLS is unsupported and its optimistic-concurrency/transaction constraints require additional proof; DynamoDB remains a non-relational challenger. No service or topology is selected.
- DII identity-state transaction must atomically bind identity record + tenant/client/request-reference + canonical request digest + identity audit event. MAS credential persistence is separate; no distributed transaction is assumed. MAS must durably journal enrollment intent and recover by retrying the same reference; activation semantics remain a protocol decision.
- Rechecked related PRs: DII #277 exact head 06e878be381dcfc3363ca705b6624b93c8f5e0a3 CI runs 50126140910, 50126140956, 50126140896, 50126141119, 50126141110 all success; DII #279 exact head fdf2e093ee3f99d6e40b5c31fbb4f2ef9599133a runs 50135559355, 50135559365, 50135559525, 50135559429, 50135559610 all success; MAS #11 exact head 388398a8d13f97ace60a4b2cca0e037a51a3f81d run 50126108251 success. These PRs have no independent review submissions or inline threads in the current review API snapshot. DII #278 has owner approval on an earlier head only; approval must be refreshed after the new commits.
- DII #278 exact pre-session head 907f86319dfda598db0b8685f4195aba4569ea4f passed Verification Platform CI run 50140392815. New exact-head CI must be rechecked after this documentation update. PR remains draft/open; no independent review; no merge.
- No runtime code, schema/migration, route, endpoint, persistence adapter, runner wiring, AWS/Cloudflare/IAM/secrets, MTS, TradeMate, production infrastructure or deployment change was made.
- Remaining gates: select/finalize service product and service ownership; prove tenant isolation, atomic registration, retry/recovery, privacy/deletion, backup/restore and DR; define DII–MAS enrollment protocol; independent security review; separate explicit approval before provisioning or implementation.
### Session closeout — architecture refinement and validation state — 2026-12-17

- ADR now includes a proposed logical data model and a crash-recoverable DII–MAS enrollment saga. The proposed pending/active transition requires a new versioned contract; it is not silently added to v0.1.
- Documentation patches were inspected for all 11 PR #278 files. The old Durable Object/SQLite + AWS witness proposal remains excluded; the new direction does not reconnect that Worker or reuse its topology.
- Exact head `2650d07369bd63c317fc96791a3800bdbfd67072` is the pre-closeout documentation head. Verification Platform CI run `50141315312` and DII Worker configuration validation run `50141315367` were still in progress when last inspected; final head CI must be rechecked.
- PR #278 remains draft/open/mergeable, with no inline threads. Its only review is the owner's approval at 2026-12-17 19:20:16Z on a stale earlier head. No independent approval is present. Do not merge.
- All work in this session is documentation-only. No runtime code, migrations, endpoint, API, persistence, runner wiring, AWS/Cloudflare/IAM/secrets, MTS, TradeMate, infrastructure or deployment changes.
### Additional source finding — legacy DII identity schema is not tenant-safe for reuse — 2026-12-17

- Read migrations 0001, 0003, 0005, 0008, 0010 and 0017. The legacy first-party identities table has no tenant_id, uses globally unique normalized email and stores password_hash; the same schema includes sessions, OAuth and audit tables. Migration 0008 adds password-reset/email-verification tokens, MFA credentials/enrollments, recovery-code hashes and MFA login challenges.
- The inspected core first-party migrations do not establish tenant RLS. The optional customer metadata schema separately demonstrates tenant-scoped RLS; do not generalize that evidence to the legacy first-party identity tables.
- New Metadusk state service requires a new tenant-aware schema and migration lineage. Do not reuse legacy first-party schema unchanged; do not carry password, MFA, session, refresh-token or signing-private-key state into the new service. A separate DII-to-MAS credential/session migration plan is required and not authorized yet.
- Corrected the first-party authority ADR, readiness audit, launch roadmap, MIVC service-boundary document and Identity Core README to reflect the DII/MAS ownership split and legacy schema limitation.
- PR #278 remains documentation-only, draft and unmerged. Latest exact-head CI must be inspected after the most recent documentation commits; owner approval on an earlier head is stale; no independent review is present.
### Scope clarification — MIS + first-party remains unresolved — 2026-12-17

- The owner-approved Metadusk identity-state service direction applies only to standalone + first-party. It does not automatically extend to MIS + first-party. MIS remains metadata/protocol storage only; that cell has no selected identity-state authority and remains unqualified.
- Updated the endpoint state-authority matrix, operating-mode contract, registration readiness audit and launch roadmap to preserve this boundary. The three customer storage choices remain unchanged.
- Latest inspected pre-closeout head `a7cc0d4527e1504acce4c5691bf76202e5257db1` had runtime smoke run `50141962210` pending, provider/VPC qualification `50141962240` queued/in progress, and Worker validation `50141962207` queued. No exact-head Verification Platform CI run had surfaced at the time of this note. The final ledger commit will trigger/restart applicable PR checks; recheck its exact head before reporting validation.
- PR #278 remains draft/open and unmerged. Owner approval remains stale; independent review remains absent. No infrastructure or runtime work is authorized.


### 2026-12-17 — standalone first-party state-service reference architecture

- Re-read the canonical architecture records in the required order, repository AGENTS.md, storage-mode parity contract, Identity Core README and the existing first-party authority ADR. The proposed service remains limited to standalone + first-party; MIS + first-party remains unresolved.
- Added `docs/architecture/DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-REFERENCE-ARCHITECTURE.md` to PR #278. It defines the service/authority boundary, logical tenant-aware data model, PostgreSQL RLS and role requirements, atomic registration/idempotency outcomes, lifecycle/versioning, append-only audit and tamper-evidence considerations, DII–MAS saga boundary, conceptual API capabilities and failure semantics, privacy/key custody, backup/restore/DR, operational separation and qualification gates.
- The logical schema is not SQL and does not reuse the legacy Identity Core migrations. No endpoint path, database product, AWS account/region/topology, IAM, key service, schema migration, implementation or production service was selected or authorized. Aurora PostgreSQL remains the first candidate for qualification only; RDS PostgreSQL remains the relational alternative; DynamoDB remains a challenger.
- Important design controls captured: tenant identity must be derived from authenticated service binding rather than caller-supplied tenant fields; tenant-aware composite keys/foreign keys and RLS are both required; runtime DB role must not own tables or have BYPASSRLS/DDL; transaction-local tenant context must not leak through pooled connections; registration identity + request reservation + audit event commit atomically; retries after unknown outcomes reuse the same request reference; no plain unsalted hashes of low-entropy PII.
- Audit design does not presume a second witness/database. DII remains database-free; MAS owns all authentication credentials/factors/sessions/tokens; MIS remains storage-only; MTS remains database-free/transient. The proposed DII–MAS pending/active saga still requires a separately approved versioned contract and is not part of v0.1.
- Updated the first-party authority ADR to link the companion reference architecture. Documentation-only change; no runtime code, tests, routes, endpoints, schemas/migrations, persistence adapters, runner wiring, AWS/Cloudflare/IAM/secrets, MTS, TradeMate, infrastructure or deployments changed.
- Before this session's additions, PR #278 head `5490142154173861f88d1219f53dd11c2eb2c813` had 18 successful checks and one skipped publish check (19 total); the publish skip is expected for the gated non-release path. Owner approval remained on an earlier head and stale; no independent review or inline threads were recorded. New commits require exact-head CI revalidation and fresh owner approval; keep PR draft/unmerged.
- Current branch commit after adding the reference architecture: `ff60156be843733b4070613764f0a9a93f66cfd0`; subsequent ADR/ledger updates will advance the head. Re-fetch exact PR head/checks/reviews after all documentation commits.
- No independent security review is claimed. All six storage/authority profiles remain unqualified; independent review and explicit approval gates remain in force.


### 2026-12-17 — engine-neutral logical schema specification

- Re-read canonical architecture records and the current first-party authority ADR/reference architecture on exact PR #278 head `2d1e6220ff853150632c384cc14ad21ae9a3342c` before this change. Confirmed scope remains standalone + first-party only; MIS + first-party is unresolved.
- Added `docs/architecture/DII-FIRST-PARTY-IDENTITY-STATE-LOGICAL-SCHEMA-SPECIFICATION.md`. It defines a logical attribute dictionary for tenant registry/client binding, identity, registration idempotency, keyed identifier index, append-only identity audit, organization relationship, proofing-decision reference and privacy request; required composite keys/FKs/indexes; tenant/RLS/runtime-role controls; atomic registration and lifecycle transaction semantics; canonicalization and fingerprint-rotation requirements; and the physical-schema qualification checklist.
- The specification deliberately remains engine-neutral and does not contain SQL/DDL, ORM models, migration code, endpoint paths, deployment topology or resource selections. Aurora PostgreSQL remains a candidate for qualification, not a selected product; RDS PostgreSQL remains the relational alternative; DynamoDB remains a challenger.
- Important unresolved matters are explicitly called out rather than invented: exact identity attributes, tenant/client binding provisioning authority, human-identifier uniqueness scope and normalization, fingerprint/digest key custody and rotation, lifecycle states, whether registration reservation has an intermediate durable state, audit chain/retention, organization record authority, proofing reference contract, privacy/deletion/legal hold, and backup/DR targets.
- Linked the new schema specification from the first-party authority ADR. The earlier reference architecture remains its companion design.
- All changes remain documentation-only. No code, tests, API routes, endpoints, schema/migrations, persistence adapter, runner wiring, database, AWS/Cloudflare, IAM, secrets, MTS, TradeMate, infrastructure or deployment changed.
- At the start of this session, exact PR head `2d1e6220ff853150632c384cc14ad21ae9a3342c` had five associated workflows successful: Verification Platform CI `50147367155`, identity staging runtime smoke `50147367164`, DII provider/VPC qualification `50147367185`, signer Worker configuration validation `50147367050`, and production image publisher `50147368265`. These results predate the new documentation commits and must not be represented as checks for the final head.
- At session start, PR #278 was open/draft/unmerged/mergeable. Only recorded review was owner approval at `2026-12-17T19:20:16Z` on an earlier head; no independent review and no inline review threads. Recheck exact final head and workflows after ledger update; fresh owner approval and independent review remain outstanding.
- No independent security review is claimed. All six storage/authority profiles remain unqualified.


### Exact-head revalidation after logical schema specification — 2026-12-17

- PR #278 head after schema specification and ADR link: `2ab642a47988d4f98c1f345658d40f25075718c3`; base remains `main` at `650fa670f26e2f065ceb63c6236a8bba7fd32e13`.
- The PR file list now contains 13 documentation files, including the new 454-line logical schema specification and the 310-line service reference architecture. No runtime source, tests, route, endpoint, schema migration, deployment or infrastructure file is changed.
- Exact-head GitHub check-runs query at this SHA returned five checks: three queued (first-party PostgreSQL account-security integration, synthetic provider runtime/HTTP smoke, database-free production image build), one `qualify` queued, and DII Worker bundle validation in progress. None had concluded at the time of this entry. Do not reuse the previous head's successful workflow results as evidence for this SHA.
- PR remains open, draft, unmerged and mergeable. The only submitted review remains owner approval by `deukleinz` at `2026-12-17T19:20:16Z`, which predates the current changes. No independent review or inline review threads are recorded.
- Keep PR #278 draft/unmerged. Recheck exact-head CI after this ledger commit, obtain fresh owner approval on the final head and independent review before any merge. Independent security review remains a production gate.


### 2026-12-17 — standalone first-party state-service conformance specification

- Re-read the canonical records in the order required by `AGENTS.md`: unified consolidation ledger; DII/MTS operating-mode contract; endpoint state-authority matrix; MIVC service boundaries; launch roadmap; then the Identity Core README and first-party authority ADR. Reconfirmed the owner-directed state-service exception applies only to standalone + first-party; MIS + first-party remains unresolved; DII Identity Core remains database-free; MAS owns credentials/authentication state; MIS is storage-only; MTS remains zero-database/transient.
- Added `docs/architecture/DII-FIRST-PARTY-IDENTITY-STATE-SERVICE-CONFORMANCE-SPECIFICATION.md`. It defines proposed measurable qualification cases for tenant identity/isolation, PostgreSQL RLS and privilege boundaries, pooled-connection tenant-context isolation, atomic registration/idempotency, duplicate detection, concurrent requests, lifecycle/versioning/revocation, audit integrity, privacy/export/deletion, failure injection, durability, backup/restore/DR, DII–MAS saga recovery and operational security/observability.
- The specification explicitly requires real service/database testing, multiple tenants and service instances, fresh-connection readback, deterministic synthetic fixtures, side-effect assertions and evidence manifests. Mocks, in-memory repositories, unit tests and green CI cannot establish durable-state conformance. No conformance runner was implemented or executed.
- It does not invent API paths, physical schema, numeric RPO/RTO/SLO targets, lifecycle enums or DII–MAS pending/active operations. The proposed MAS saga remains unapproved and outside DII–MAS v0.1. MIS + first-party remains excluded and unqualified.
- Linked the conformance specification from `ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md`. All changes remain documentation-only. No code, tests, endpoints, migrations, persistence adapters, runner wiring, database product, AWS/Cloudflare resource, IAM, secret, key, MTS, TradeMate, infrastructure or deployment changed.
- At the start of this session, PR #278 exact head was `4e8a5c546d631e7876f8bd0b8747c6a20d513f90`: DII provider/VPC qualification, signer Worker configuration validation, identity staging runtime smoke and production image publisher workflows were successful; Verification Platform CI `50148351619` was in progress. These are pre-change results and are not evidence for the new head.
- PR #278 was open, draft, unmerged and mergeable at the start of the session. Its only review remained owner approval by `deukleinz` at `2026-12-17T19:20:16Z` on an earlier head; no independent review or inline review threads were present. Recheck exact-head workflow runs and review state after the ledger commit. Keep the PR draft/unmerged.
- No independent security review is claimed. No storage/authority profile is newly qualified. Separate explicit owner approval remains required before provisioning or implementation; production use additionally requires independent security review.


### Conformance inventory and PR metadata reconciliation — 2026-12-17

- Updated `docs/architecture/DII-STORAGE-MODE-CONFORMANCE-RUNNER-INVENTORY.md` to link the new conformance specification and explicitly state that no executable runner, process registry, shared-matrix mapping or test was added. Standalone + first-party remains unmapped and unqualified.
- Updated PR #278 description to enumerate the three architecture deliverables and their non-implementation boundaries; reconciled the changed-file count to the actual 14-file PR inventory.
- Final branch head at this ledger snapshot: `a74f7088aae86892aac72d060a6776cf39ebf9a3`. This commit includes the conformance spec, ADR link, runner-inventory link and ledger record. Exact-head workflow runs must be queried after this final commit; no prior-head checks are transferable.
- PR #278 remains open, draft, unmerged and mergeable. The only review remains the owner's 2026-12-17 19:20:16Z approval on an earlier commit; no independent review or inline threads are recorded. Do not merge.
- The historical `ADR-DII-METADUSK-OPERATED-STATE-AUTHORITY.md` remains explicitly superseded and is not revived. Its Cloudflare Durable Object/SQLite + AWS DynamoDB/S3 witness topology is not part of the current design.
- No runtime code, tests, API, migrations, persistence adapter, runner wiring, database product, cloud resource, IAM, secret, key, MTS, TradeMate, infrastructure or deployment change was made.


### 2026-12-17 — DII–MAS registration applicability and recovery design continuation

- Re-read the canonical DII/MTS records in the required order before continuing: this unified ledger; `DII-MTS-DATABASE-OWNERSHIP-AND-OPERATING-MODES.md`; `DII-ENDPOINT-STATE-AUTHORITY-MATRIX.md`; `architecture/mivc-architecture-and-service-boundaries.md`; `FINALIZATION-AND-LAUNCH-ROADMAP.md`; then the Identity Core README and the current first-party authority ADR. Reconfirmed DII identity authority, MAS authentication/credential/session authority, MIS storage-only, MTS transient/zero-database, and no production implementation or infrastructure changes without explicit approval.
- Revalidated current PRs before changes:
  - DII #277 open, non-draft, unmerged; head `06e878be381dcfc3363ca705b6624b93c8f5e0a3`. Its five associated workflows completed successfully. Only the owner approval was recorded; no independent review or inline threads.
  - MAS #11 open, non-draft, unmerged; head `388398a8d13f97ace60a4b2cca0e037a51a3f81d`. Its MAS core verification workflow completed successfully. No submitted reviews or inline threads.
  - DII #278 open, draft, unmerged; prior head `60eaa67f25f68fb5616d03ed5d49f10ed86927e8`. Its five associated workflows completed successfully. Only owner approval was recorded, and it predates the latest head; no independent review or inline threads.
- Added `docs/architecture/DII-MAS-REGISTRATION-APPLICABILITY-AND-V0.2-DESIGN.md` to PR #278. It maps the six storage/authority profiles, clarifies that v0.1 is not a universal registrar, records delegated-customer credential ownership, identifies the customer-owned DB first-party registrar gap, keeps MIS + first-party unresolved, and defines the cross-service recovery questions for a future versioned contract. It is explicitly design-only.
- Added section 14 to `DII-MAS-REGISTRATION-AUTHORITY-READINESS-AUDIT.md` to correct the earlier audit sections 8–9: the later owner-approved ADR supersedes the former no-fourth-authority constraint only for standalone + first-party. The historical DO/SQLite + DynamoDB/S3 proposal remains superseded; no product, topology, endpoint, schema, IAM, secret or deployment is selected.
- Source finding preserved: MAS `IdentityRegistrationService` calls DII before persisting/looking up a credential; there is no proven durable enrollment intent before the DII call, the credential repository has no approved durable production adapter, and the audit sink is not proven atomic with credential persistence. The current source therefore does not establish changed-password retry protection after DII success but before credential commit, cross-instance single-winner semantics or durable audit completion. Do not connect this foundation to DII's legacy password-bearing `POST /v1/identities` route.
- Proposed recovery shape is a discussion candidate only. Whether DII identity lifecycle needs pending/activation semantics remains unresolved; do not invent status values or endpoints. Any schema or operation change requires a versioned DII–MAS contract and independent review.
- All work in this continuation is documentation-only on the existing PR #278 branch. No runtime code, tests, API routes, endpoints, migrations, persistence adapters, conformance runner wiring, database product, AWS/Cloudflare resource, IAM, secret, key, MTS, TradeMate, infrastructure, deployment, provider activation or customer data changed.
- PR #278 must remain draft/unmerged. Revalidate exact-head CI and review state after the ledger commit; owner approval on an earlier head is stale, independent review is absent, and no production qualification is claimed.


### MAS repository contract drift and retry-window audit — 2026-12-17

- Continued read-only inspection of MAS `packages/credentials/src/credential-repository.mjs`, its tests, `packages/authentication/src/identity-registration-service.mjs`, and `docs/CREDENTIAL-REPOSITORY-CONTRACT.md`.
- Found documentation drift: the implementation's canonical credential record includes `enrollmentRequestRef` and the repository port includes `findPasswordCredentialByEnrollmentRequest`; the current MAS credential repository contract document omits these fields/operations.
- Confirmed the MAS registration unit tests reject a changed password only after a credential record already exists. They do not test the failure window after DII has committed an identity but before MAS has committed a credential. In that window, a retry with the same DII identity request/reference but a different password can find no existing MAS credential and create a verifier from the new password. The current test suite therefore does not prove password binding across this failure window.
- Added these source-backed findings to section 9 of `DII-MAS-REGISTRATION-APPLICABILITY-AND-V0.2-DESIGN.md`. The required design response is a durable MAS enrollment intent committed before the DII call, with tenant/client/reference uniqueness and a safe request-binding/retry policy. Do not store raw passwords or invent an unreviewed password-derived digest/state machine.
- No MAS code, tests, docs, API, persistence adapter, runtime or infrastructure was changed in this continuation. A separate MAS documentation reconciliation is still needed for the credential repository contract.


### Cross-repository MAS contract documentation alignment — 2026-12-17

- Opened MAS draft PR #12: https://github.com/Iamgetty/Metadusk-Authentication-System/pull/12, branch `docs/mas-credential-repository-contract-alignment-2026-12-17`, head `a9e2a057e82e61ba4cbf93cbfb19a4ba3de1612b`.
- PR #12 updates only `docs/CREDENTIAL-REPOSITORY-CONTRACT.md` to match the implementation: canonical records include `enrollmentRequestRef`; the repository port includes tenant-scoped enrollment-reference lookup and retry uniqueness semantics; and the document now records the lack of a production adapter and the unqualified cross-service retry window. No MAS code or tests were changed.
- PR #12 is open, draft, unmerged and mergeable at the captured snapshot. Its exact-head workflow query returned no runs; no reviews or inline threads are recorded. Do not treat the documentation change as adapter qualification.
- Rechecked DII PR #278 after the preceding documentation updates: head `b6b1ca4aff445cec84a61486cf0eb3d670c50758`, open/draft/unmerged/mergeable, 15 documentation files. Five exact-head workflows were observed: DII provider/VPC qualification and staging runtime smoke in progress; production image publisher pending; signer Worker validation and Verification Platform CI queued. The only review remains owner approval at `2026-12-17T19:20:16Z` on an earlier head; no independent review or inline threads. Recheck after this ledger commit.
- No runtime code, executable tests, API routes, endpoints, schema migrations, persistence adapters, database products, cloud resources, IAM, secrets, keys, MTS, TradeMate, infrastructure, deployments, provider activation or customer data changed.


### DII–MAS durable enrollment-intent recovery design — 2026-12-17

- Re-read the five canonical DII/MTS records in the required order, then inspected the current MAS IdentityRegistrationService, credential repository port, registration tests and MAS credential repository contract draft. Reconfirmed all service boundaries and the documentation-only/no-implementation gate.
- Confirmed from current MAS source that the orchestrator calls DII before creating the password verifier or credential record. Existing tests reject a changed password only after a credential record exists; they do not cover DII success followed by MAS credential-persistence failure.
- Identified an additional scope mismatch: the DII registration idempotency scope is tenant + client + request reference, while the MAS enrollment credential lookup currently uses tenant + request reference only. The v0.2 design must either enforce tenant-wide uniqueness or, preferably, align the full tenant/client/reference tuple in MAS.
- Added `docs/architecture/MAS-DURABLE-ENROLLMENT-INTENT-AND-REGISTRATION-RECOVERY.md` in MAS draft PR #13: https://github.com/Iamgetty/Metadusk-Authentication-System/pull/13 (head `38f65ffb1e8a7656f75c2148f4c649b5927473f4`). The proposal reserves an MAS-owned durable enrollment intent before DII, binds it to a canonical identity-request keyed MAC and one Argon2id verifier, verifies both on retry, sends only credential-free identity attributes to DII, then atomically commits the MAS credential + completed intent + secret-free outbox after DII returns its subject. It proposes no DII pending/activation state solely for password enrollment.
- Added section 10 to DII's `DII-MAS-REGISTRATION-APPLICABILITY-AND-V0.2-DESIGN.md` in PR #278 to cross-reference the candidate protocol, explain the scope mismatch and preserve all unresolved design decisions.
- Both changes are documentation-only proposals. No endpoints, status enums, repository interfaces, schema, migrations, tests, runtime, database product, key-management service, IAM, secrets, cloud resources, MTS, TradeMate, infrastructure or deployment were changed.
- Open design decisions include canonical request encoding, keyed-MAC custody/version/rotation, intent lifecycle/expiry/tombstones, durable transaction interfaces, outbox semantics, client-scoped idempotency, authentication gating, cleanup/privacy/DR and independent security review. Do not implement or call this v0.2 until these decisions are approved.


### MAS enrollment-intent threat model and decision register — 2026-12-17

- Re-read the canonical DII/MTS records in the required order, then revisited the DII registration applicability note and MAS v0.1 integration/credential repository contracts. Preserved DII identity authority, MAS credential/authentication authority, MIS storage-only boundary, MTS zero-database boundary, and the standalone + first-party-only scope of the Metadusk state-service direction.
- Extended MAS PR #13 with section 10, a threat model and security decision register for incomplete-intent password verifiers, full tenant/client/reference replay scope, changed-identity reuse, concurrent reservation races, DII response loss, MAS crash recovery, password-verification oracle risk, Argon2id resource exhaustion, MAC key rotation/loss, privacy retention and tombstone cleanup. Added explicit linearization points for intent reservation, retry acceptance, credential completion and authentication eligibility.
- Added section 11 to DII's registration applicability note to cross-reference the threat model and its cross-service requirements: shared versioned canonicalization/golden vectors, full tenant/client/reference scope, retention of old MAC verification keys for unresolved intents/tombstones when only MACs are stored, fail-closed key loss, and no DB transaction held across the DII network call.
- MAS PR #13 latest recorded head: `49ac2bfcaeb55c5862d2a4a3dd6c4dae340f9948`; open/draft/unmerged; one documentation file. DII PR #278 must be re-fetched after this ledger update for its exact new head and workflow status.
- These are architecture proposals only. No MAC algorithm, key-management product, database, schema, endpoint, status enum, API/repository interface, migration, test, runtime, infrastructure, IAM, secret, cloud resource, MTS, TradeMate or deployment was selected or changed. No implementation or production authorization is implied.


### DII/MAS cross-repository source audit — 2026-12-17

- Re-read the five canonical DII/MTS documents in required order from current main, then inspected the DII launch/authority notes, MAS v0.1 integration proposal, MAS credential repository contract and actual MAS main source.
- Confirmed a concrete idempotency-scope mismatch: DII registration messages bind tenant + client + registration reference, while MAS v0.1 repository lookup and deterministic credential-ID derivation currently use tenant + reference only. MAS validates clientId but omits it from the lookup/ID derivation. This can cause distinct clients in one tenant to collide. Do not weaken DII's scope to match MAS; resolve in a coordinated v0.2 contract.
- Confirmed the existing MAS registration service calls DII before creating the Argon2id verifier, so changed-password reuse remains possible in the DII-success/MAS-persistence-failure window. The current audit sink is appended after credential persistence and is not proven transactional with the credential.
- Updated MAS PR #13 with a source-level audit of those exact gaps. Updated MAS PR #12 to distinguish its current v0.1 tenant+reference port from the proposed v0.2 tenant+client+reference requirement. Updated DII PR #278 applicability design with the cross-repository mismatch and non-action constraints.
- MAS PR #13 branch head advanced to `ae25899d1f6f3b14318a4e0f371361430b32150b`; MAS PR #12 branch head advanced to `3fb70724b6bc87ebeb88ebc690c223f0b1f1752d`. DII PR #278 branch head must be re-fetched after this ledger commit. These changes are documentation only.
- No runtime code, tests, API, contract v0.1, schemas, migrations, repository ports, credential IDs, persistence adapters, database products, key management, IAM, secrets, cloud resources, MTS, TradeMate or deployment were changed.
- Merge policy reaffirmed: user has granted standing merge approval, but no PR is due to merge until exact-head required CI, branch protection, independent review and all applicable architecture/security gates are satisfied. Owner approval alone is not independent review.


### Joint DII–MAS v0.1/v0.2 protocol delta — 2026-12-17

- Added a cross-repository v0.1 → v0.2 delta to MAS PR #13 and cross-referenced it in DII PR #278.
- v0.1 explicitly creates the DII identity before MAS persists its verifier. Proposed v0.2 reverses only the MAS orchestration order: durable MAS intent/verifier reservation first, then credential-free DII registration, then atomic MAS credential + intent completion + outbox. The pinned v0.1 schema/semantics must not be silently reinterpreted.
- v0.2 must align tenant + client + registration reference throughout MAS intent, credential uniqueness, DII idempotency and recovery. Current MAS source and repository port do not yet support that full scope.
- Shared canonicalization remains unresolved: UTF-8, Unicode normalization, email case/trim rules, display-name whitespace, field ordering/inclusion, null/omitted semantics and scope encoding need one normative specification and cross-repository golden vectors. Existing MAS normalization is implementation evidence, not a standard.
- No v0.1 schema, runtime, repository port, endpoint, migration, persistence adapter or test was changed. No v0.2 contract is approved or implemented.


### 2026-12-17 — DII/MAS v0.2 canonicalization design work

- Re-read the five canonical DII/MTS architecture and roadmap documents in the required order before continuing.
- Rechecked exact heads, PR metadata, reviews, inline threads, pull-request and push workflows, and combined statuses for DII #277/#278 and MAS #11/#12/#13.
- DII #278 latest head at recheck: 4d68ec3763ddbc99825c5a73607426c3a74bf195; PR is open, draft, and currently reported mergeable. Exact-head pull-request workflows completed successfully (five workflows). The only recorded review is owner approval on an earlier head; no independent review or inline threads. Keep draft/unmerged.
- DII #277 latest head: 06e878be381dcfc3363ca705b6624b93c8f5e0a3; five exact-head pull-request workflows completed successfully. Only owner approval is recorded; no independent review or inline threads. Prototype remains non-production.
- MAS #11 latest head: 388398a8d13f97ace60a4b2cca0e037a51a3f81d; exact-head pull-request and push MAS core verification passed. No review or inline threads. Prototype remains non-production.
- MAS #12 latest head: 3fb70724b6bc87ebeb88ebc690c223f0b1f1752d; exact-head pull-request and push MAS core verification passed. No review or inline threads.
- MAS #13 latest head: 85e19a1b557856eb5b27ed8f5dfe2e81169135f2; exact-head pull-request and push MAS core verification passed. No review or inline threads.
- Added a candidate shared canonicalization note in the DII design branch and cross-referenced it from DII registration applicability and MAS enrollment-intent design. It proposes deterministic field-ID/length-prefixed UTF-8 framing, but deliberately leaves email/display-name normalization, identifier syntax, MAC algorithm and key lifecycle unresolved. A shared golden-vector matrix is specified; no vectors are declared normative yet.
- No runtime code, tests, API contract, endpoints, schemas, migrations, persistence adapters, database product, key-management system, IAM, secrets, cloud resources, MTS, TradeMate or deployments changed.
- No PR merged. Standing merge approval does not waive independent security review, exact-head required checks, branch protection or architecture gates.


### 2026-12-17 — canonicalization branch validation update

- DII #278 head before this ledger correction: 06365dfc10b195f041bd164fea16c3ea9754f513. GitHub recheck reports mergeable=true; branch compare is 78 ahead / 0 behind main. Five exact-head PR workflows are now queued/in progress (Verification Platform CI, DII provider/VPC qualification, signer Worker validation, staging runtime smoke and image-publisher qualification). No exact-head push workflows were returned. Do not merge until all required workflows finish and independent review is obtained.
- MAS #13 head: 7661ded93f958798848e1a24003a75ac91fe9e95. Exact-head MAS core verification passed for both pull_request run 50159445996 and push run 50159436758. PR remains draft, with no reviews or inline threads.
- The shared canonicalization proposal is explicitly non-normative: framing is a candidate; field normalization, identifier syntax, MAC algorithm and key lifecycle remain open. No canonical byte or MAC golden vectors have been frozen.
- The earlier entry's PR #278 mergeable=false and no-run observations are superseded by this recheck: mergeable is now true and five exact-head PR workflows have started. Owner approval remains on an earlier head and is not independent review.


### 2026-12-17 — candidate enrollment-intent state machine

- Added docs/architecture/DII-MAS-ENROLLMENT-INTENT-STATE-MACHINE-V0.2.md on the DII registration-design branch and cross-referenced it from DII registration applicability and MAS enrollment-intent design.
- The candidate separates durable business states (RESERVED, COMPLETED, REJECTED, EXPIRED_TOMBSTONED) from retryable transport activity and bounded worker leases/fencing generations.
- It specifies first-writer verifier/request-binding semantics, exact DII retry after ambiguous outcomes, stale-worker fencing, atomic MAS credential + intent + outbox completion, DII-side privacy-safe idempotency, authentication eligibility, tombstone safeguards and fault-injection requirements.
- All states and operational parameters remain proposals. No state enum, schema, endpoint, lease implementation, repository interface, migration, test or runtime was added.
- No production implementation, infrastructure, provider activation, secret/IAM, MTS or TradeMate change was made.


### 2026-12-17 — enrollment state-machine exact-head status

- DII PR #278 latest head: d874f01b3d470c7a9cbad3d6b1efa432726b1730; GitHub mergeable=true; exact-head pull-request workflows at recheck: DII signer Worker configuration validation: in_progress; DII production image publisher: pending; DII provider and VPC qualification: in_progress; Identity GitHub-hosted staging runtime smoke: in_progress; Verification platform CI: queued. No push workflows were returned.
- The only review is owner approval dated 2026-12-17 19:20 UTC on an earlier head; it is stale. Review threads: 0. No independent security review is recorded. Keep PR draft/unmerged.
- MAS PR #13 latest head 731b876141048d5b15241147f58835459c9306b2 passed exact-head MAS core verification on pull_request run 50160404384 and push run 50160396421; no reviews or inline threads.
- The DII state-machine proposal is documentation-only. No implementation, executable tests, schema, endpoint, migration, provider, infrastructure or production change was made.


### 2026-12-17 — DII identity normalization source audit

- Inspected DII main `apps/identity-core/src/identity-service.mjs`: email uses `trim().toLowerCase()`, a 254 UTF-16-code-unit cap and the current regex; displayName rejects U+0000–U+001F/U+007F, trims edges and requires 1–100 UTF-16 code units. No NFC/NFKC or IDNA conversion occurs in this code.
- Inspected MAS main `packages/authentication/src/identity-registration-service.mjs`: it requires pre-trimmed raw values, lowercases email, trims displayName, and does not enforce DII's displayName control-character rule. Raw-input acceptance therefore differs between services.
- DII's current email regex does not reject every control character (notably NUL); do not promote it unchanged without a versioned control-character policy.
- Added a non-normative candidate v0.2 normalization/parity policy to the canonicalization proposal and cross-referenced it from DII applicability and MAS enrollment-intent design.
- No runtime code, tests, contract schema, endpoint, migration or provider implementation was changed. v0.1 remains unchanged; normalization policy and Unicode determinism require joint owner approval.



### 2026-12-17 — continuation: cross-repository status and normalization review (22:29 UTC+1)

- Re-read the five canonical DII/MTS documents from `main` in the required order. Important reconciliation note: the `main` ledger and older mainline architecture text still contain the earlier blanket no-fourth-authority/no-Metadusk-first-party-state position. The scoped owner decision for a separately operated durable identity-state service applies only to standalone + first-party and is recorded in the open PR #278 branch; it is not yet merged into `main`. Do not treat the branch proposal as an implemented or production-qualified service.
- Rechecked exact current PR heads, review submissions, inline threads and pull-request workflow runs:
  - DII #277 head `06e878be381dcfc3363ca705b6624b93c8f5e0a3`: five workflows completed successfully; one owner approval (2026-12-17 19:20:43 UTC), zero inline threads. Independent security review remains absent.
  - DII #278 head `8cdfae32806a2421826db98bf45079a829a41fac`: five workflows completed successfully; one owner approval (2026-12-17 19:20:16 UTC), zero inline threads. PR is open/draft/mergeable. The approval predates the latest branch updates and is not treated as approval of this exact head; independent review remains absent.
  - MAS #11 head `388398a8d13f97ace60a4b2cca0e037a51a3f81d`: MAS core verification passed; no reviews or inline threads.
  - MAS #12 head `3fb70724b6bc87ebeb88ebc690c223f0b1f1752d`: MAS core verification passed; no reviews or inline threads.
  - MAS #13 head `c5b2c4a8f49b57e37b7614b1d6e84212b72dceae`: MAS core verification passed; no reviews or inline threads.
- Re-inspected the DII canonicalization proposal and MAS current `identity-registration-service.mjs`. Confirmed the canonicalization document correctly remains non-normative: binary framing is only a candidate; email/display-name normalization, identifier syntax/byte bounds, Unicode-version behavior, malformed-surrogate policy, MAC algorithm/key lifecycle and migration compatibility remain open. No shared canonical bytes or MAC vectors should be frozen yet.
- Reconfirmed the MAS v0.1 implementation mismatch: its credential lookup and deterministic credential ID omit `clientId`, even though DII registration binds tenant + client + reference. MAS calls DII before generating the Argon2id verifier; the audit append occurs after credential persistence and is not proven transactional. These are design blockers for v0.2, not authorization to change v0.1.
- Next safe work is to prepare a joint decision register / review checklist for canonicalization and the tenant-client-reference idempotency tuple, then obtain explicit contract-owner decisions before publishing normative vectors or changing runtime interfaces.
- No PR was merged. No runtime code, tests, API, schema, migration, repository port, persistence adapter, database product, key-management system, IAM, secrets, AWS/Cloudflare resources, MTS, TradeMate, infrastructure, deployment, provider activation or customer data changed. Standing merge approval remains subject to exact-head branch protection, independent review and security/architecture gates.



### 2026-12-17 — DII implementation and live launch recheck

- Merged DII PR #279 at `48c49dcc202fd8dd1ef1006f6181eec34bae747a` after verifying all five exact-head pull-request workflows succeeded and GitHub accepted the merge. The change prevents a negative delegated shadow-account rejection check from falsely passing the positive customer registration capability. It adds a regression test; it does not qualify any storage/authority cell.
- Re-read the current `main` canonical docs in the required order and the current launch roadmap. The roadmap on `main` still has stale/conflicting first-party state statements: it requires both identity authorities at launch, but describes customer-owned PostgreSQL as first-party durable state; the later scoped owner decision in DII #278 is not yet merged. MIS + first-party remains explicitly unresolved under the scoped decision. Do not implement against the contradictory mainline text without reconciling the decision.
- Live AWS read-only inventory in `eu-north-1`:
  - Dedicated DII EC2 host `i-0886162025ac685f4` is running and SSM Online.
  - Read-only SSM inspection completed successfully: `metadusk-dii.service` and `cloudflared-dii.service` are inactive; no Docker containers are running; no listeners on 8788/8789; expected `identity.env`, `first-party.env`, `provider-config.env` and `/opt/metadusk-dii/image.env` are absent. A local DII image exists untagged in Docker, but no runtime is active.
  - The only RDS instance returned is `trademate-db`; no DII-owned/Metadusk first-party RDS endpoint was found. Do not use TradeMate's database for Metadusk first-party identity.
  - ECR `metadusk/dii-production` exists and contains five image records, including three immutable dated release tags. The recorded prior release tags predate the latest merged DII source and do not establish an artifact built from current `main`.
  - Secrets Manager metadata contains the DII tunnel token and signer token, but no `metadusk/dii/production/provider-config` or first-party state-service runtime secret. Secret values were not read.
  - Existing DII KMS keys/roles are present; do not recreate them. This is resource-existence evidence, not live signer integration qualification.
- Live Cloudflare read-only inspection:
  - `metadusk-identity` is deployed at 100% and binds the DII and MTS VPC services; invocation logs/traces are enabled and persisted. This does not prove the DII origin is healthy.
  - `metadusk-dii-signer` is deployed at 100% and has a service relationship to `metadusk-dii-state-authority`.
  - `metadusk-dii-state-authority` is deployed at 100% and binds a Durable Object class `DiiTenantState` using SQLite storage, with a signer service binding. Its source reports `healthCheck` status `degraded` and explicit blockers for signer/witness runtime qualification, backup/restore, full portable-authority conformance and independent security assessment. The observed settings do not include audit-witness URL/token bindings. Logs/traces are enabled and persisted.
  - This deployed Durable Object/SQLite state authority is not treated as the approved implementation: the historical DO/SQLite proposal was superseded, the scoped owner decision does not approve this specific product/topology, and its own health check is degraded. Do not route identity traffic to it, expand it, or treat its existence as qualification. Preserve it untouched pending explicit disposition.
  - `metadusk-dii-email-relay` is deployed at 100%; the current live diagram alone does not prove sender configuration or successful email delivery.
- Current disposition: DII is **not launched**. The host and edge gateway exist, but the DII runtime/tunnel are inactive, required runtime configuration is absent, the final merged-source image is not established, and the deployed state-authority Worker is degraded and not an approved backend. No production customer traffic or live identities may be enabled.
- Implementation next step requires a binding owner choice for the durable state service product/topology. The candidate Aurora PostgreSQL architecture remains a qualification candidate only; no database product or region/topology is approved by this entry. Once chosen, implement the separate state service and narrow DII API, align DII/MAS registration and lifecycle contracts, qualify all selected launch profiles, and then proceed through exact-head review, independent security/privacy acceptance, backup/restore and operational acceptance.
- No production configuration, secrets, IAM, AWS resource, Cloudflare Worker, VPC service, tunnel, DNS, route, database, MTS or TradeMate resource was mutated during this check. The SSM command only queried service state, containers, listeners and file presence; it did not read secret values or change host state.
