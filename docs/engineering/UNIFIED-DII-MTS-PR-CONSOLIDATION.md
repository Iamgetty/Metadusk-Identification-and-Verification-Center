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

## 2026-12-17 — MAS–DII HTTP signature prototype started

### Merged decision PRs and exact CI evidence

- DII PR #276 was approved by the owner and merged to `main` at `650fa670f26e2f065ceb63c6236a8bba7fd32e13`. Its latest exact-head Verification Platform run `50113869881` completed successfully; all 12 jobs passed, including Identity Core, service tests, SDK/CLI, parser isolation on x86_64/aarch64, container/Compose, MTS isolated runtime qualification, security/SBOM and production-release gate.
- MAS PR #10 merged at `d540ff2ac16b8a1361c9232c356e60d8cd9b10c6`; main workflow `50116001452` completed successfully.
- MAS PR #9 merged at `86aabe3d32ed26f9a28c8c965a0c00782b735eab`; main workflow `50116012074` completed successfully.
- The owner submitted APPROVED reviews on DII #276 and MAS #9/#10. DII #275 was closed as superseded by #276; it was not merged.
- No production release, endpoint, key, certificate, secret, IAM, AWS, Cloudflare, database, MTS or TradeMate change was made.

### Isolated prototype branches

- DII branch: `feat/dii-mas-http-signature-verifier-prototype`; code and test source head before this ledger append: `580f16ff779c10b63045f6a7d3edf2729104ac57`.
- MAS branch: `feat/mas-dii-ed25519-http-signatures-prototype`; code and test source head before this ledger append: `37769fe9b85d1a416a9c5191a0a19b235bf8a823`.
- MAS adds the test-only workspace `packages/http-message-signatures`: MAS outbound request signing and MAS-side DII response verification.
- DII adds `apps/identity-core/src/dii-mas/http-message-signatures.mjs`: DII inbound MAS request verification and DII response signing with original-request binding. The Identity Core runtime does not import this module.
- The RFC 9421 candidate `@misskey-dev/node-http-message-signatures@1.1.3` is development/test-only. MAS pins its direct and transitive package versions via exact package versions and root npm overrides. DII pins the test dependency in the Identity Core package lockfile. This does not approve the library for production.
- Prototype tests cover Ed25519-only policy, mandatory algorithm metadata, RFC 9530 SHA-256 digest over exact raw bytes, injected mTLS peer/key/request-target/verifier/signer/clock/freshness providers, duplicate header rejection, freshness rejection and response `;req` binding.
- No numeric production freshness policy, mTLS PKI, service identity name, key custody/KMS/HSM, proxy topology, endpoint path, persistence authority or replay store has been selected.
- The prototype does not implement replay protection. State-changing registration remains unavailable until the selected identity authority's atomic replay/idempotency semantics are selected and qualified.
- PR workflows for these two prototype branches are pending; do not claim their tests passed until exact-head workflows complete.
- Independent security review remains mandatory before production use. Owner approval of the algorithm is not independent security review.

### Scope boundary

No production endpoint, runtime import, deployment, AWS/Cloudflare resource, IAM policy, secret, key/certificate, DII database, MIS, MTS or TradeMate resource was changed. No new persistence or fourth state authority was introduced.

## 2026-12-17 — Prototype PRs #277 / #11 and exact-head qualification

### PR inventory

- DII PR #277: https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/277
  - Branch `feat/dii-mas-http-signature-verifier-prototype`.
  - Source code/test/docs head before this ledger update: `591ba540ad3e959f367405c130d97836cbee4c28`.
  - Adds the DII-side verifier and response signer in `apps/identity-core/src/dii-mas/http-message-signatures.mjs`; Identity Core production routes do not import it.
- MAS PR #11: https://github.com/Iamgetty/Metadusk-Authentication-System/pull/11
  - Branch `feat/mas-dii-ed25519-http-signatures-prototype`.
  - Exact head: `82f04c0765903e3aacbbf371ed9b18be4a22d89c`.
  - Adds test-only MAS request signing and DII response verification in `packages/http-message-signatures`.
- Both PRs remain open and unmerged. No independent review submissions have been recorded for either PR. These security-sensitive changes must receive independent review before production use; owner approval of the prior architecture PRs is not an independent security review.

### Exact-head CI evidence

- MAS PR #11 exact-head run `50118232448`: success.
- DII PR #277 exact-head Verification Platform run `50118568919`: success; all 12 jobs passed, including Identity Core unit + PostgreSQL integration tests, service tests, SDK/CLI, parser seccomp x86_64/aarch64, container/Compose, secret/dependency/SBOM, MTS isolated runtime qualification and production-release-gate verification.
- DII Identity Core test job `154534586713`: 818 tests passed, 0 failed. Prototype-specific tests passed:
  - DII verifies MAS request with strict Ed25519, mTLS and exact raw-body digest providers.
  - DII rejects body tampering, absent algorithm and algorithm downgrade.
  - DII signs a response with original-request binding.
  - DII rejects duplicate Signature header values.
- DII production image publisher qualification `50118568532`: success; publish job skipped.
- DII provider/VPC qualification `50118568530`: success.
- DII signer Worker bundle validation `50118568763`: success.
- DII staging runtime smoke `50118568815`: all three qualification jobs success. This is a CI synthetic qualification, not a production deployment or activation.

### Review findings and fixes during prototype

- Initial digest generation attempted to serialize the library's digest helper return value directly and failed. Replaced digest generation with SHA-256 over the exact raw body bytes using Node crypto; the RFC 9530 verifier independently recomputes and validates the digest.
- Initial async verification callbacks compared a Promise directly with `true`, causing valid signatures to fail. Both MAS and DII wrappers now await the injected verifier result; exact-head tests pass.
- The DII identity-core package-lock records the exact candidate package version, its transitive versions and package integrity. The dependency is development-only. MAS uses exact package versions and root npm overrides in its test-only workspace; no production MAS service imports it.
- The first failed CI runs are superseded by the successful exact-head runs above; they are retained in workflow history and must not be represented as successful.

### Remaining protocol gates

- This is an isolated prototype, not a production transport adapter or endpoint. No Identity Core route or MAS public API is wired to it.
- The tests use the same selected RFC 9421 library on both sides; they are not yet independent cross-implementation interoperability evidence or an independent security audit.
- No production freshness numbers, mTLS certificate algorithm/issuer/trust roots, service identity names, KMS/HSM/key custody, proxy topology, endpoint path, token issuer, replay-state authority or persistence provider is selected.
- The prototype provides no replay protection or authorization. State-changing registration remains unavailable until the selected identity authority's atomic replay/idempotency semantics are defined and qualified.
- No DII-owned database, MIS, cache, KV, Durable Object, R2, queue or fourth state authority was added.
- No production route, key/certificate, secret, IAM, AWS/Cloudflare resource, deployment, MTS or TradeMate system was changed.

## 2026-12-17 — Node HTTP adapter compatibility follow-up

- DII PR #277 latest code/test head before this ledger update: `810446685292200141d595ac802449365de2d042`.
- MAS PR #11 latest code/test head: `e65fdcc6854ab0492e8abd085af63520a2a62879`.
- Added support for Node HTTP `getHeaders()` / `setHeader()` message objects in both wrappers; MAS and DII tests now exercise those accessors rather than only plain header maps.
- MAS exact-head PR run `50119160490`: success; signature prototype suite 10 passed, 0 failed.
- DII latest-head Verification Platform run `50119162582`: Identity Core job passed 818 tests, 0 failed, including the request verifier, body-tampering/algorithm-policy and response-binding tests. All other listed jobs had passed at the time of this ledger entry except MTS isolated runtime qualification, which was still running.
- DII provider/VPC qualification `50119162533`: success. DII signer Worker bundle validation `50119162607`: success. Identity staging smoke `50119162724`: synthetic provider smoke and database-free image jobs passed; first-party PostgreSQL account-security integration was still running. Production image publisher qualification `50119162637` was still running.
- PR #277 and PR #11 remain open and unmerged; no independent review submissions or inline review threads have been recorded.
- No production route imports the prototype. No deployment, key/certificate, secret, IAM, AWS/Cloudflare, database, MTS or TradeMate changes were made. No replay cache or new state authority was introduced.


## 2026-12-17 — DII/MAS signature component-tampering follow-up

- DII PR #277 added table-driven rejection tests for independent mutation of each signed request component: method, authority, path, content type and MAS–DII correlation identifier. The tests deliberately make the application request-target validator permissive so rejection demonstrates the signed-component integrity check rather than only target allow-list rejection.
- Added malformed signature-byte and additional signature-label/envelope ambiguity rejection tests.
- Test commit: `d4e47bf4cee98431eb94b0a88cf513f63a29ab9e`.
- Immediately preceding DII exact-head qualification for ledger head `971a52e222579f8ecde960f8b26e6951d6fb6940): Verification Platform run `50119422795` passed all 11 jobs; production image qualification `50119422836` passed with publish skipped; signer Worker validation `50119422781`, provider/VPC qualification `50119422886`, and staging runtime qualification `50119422942` all passed. The new tampering tests were added after those runs and require fresh exact-head CI.
- These tests remain within the isolated prototype. They do not provide independent cross-implementation interoperability evidence: MAS and DII still use the same RFC 9421 candidate library for parsing/canonicalization. WebCrypto provides the injected Ed25519 signer/verifier in fixtures, but does not independently validate the HTTP signature-base implementation.
- PR #277 remains open and unmerged. No independent review submissions or inline review threads were present at the last review check.
- No production route, API, deployment, key/certificate, secret, IAM, AWS/Cloudflare resource, DII database, MIS, replay store, MTS or TradeMate resource was changed. No fourth state authority was introduced.


## 2026-12-17 — Independent Node crypto Ed25519 profile test

- DII PR #277 added a test that constructs a MAS-style request and RFC 9421 Signature-Input independently of the candidate signer library, generates the Ed25519 signature using Node's native `node:crypto` implementation, and asks the DII verifier to validate it.
- The injected DII verifier callback asserts that the candidate parser's canonical signature base exactly matches a separately reconstructed profile-specific base, then verifies the signature with Node's native Ed25519 verification primitive. This checks both the profile serialization and the cryptographic primitive against an implementation independent of the selected HTTP-signature package.
- This is a focused interoperability regression test, not a complete independent RFC 9421 implementation or external security audit. DII still uses the candidate package for structured-field parsing and signature-base reconstruction; the independent expected-base construction and Node crypto signature generation/verification are the test oracle.
- Test commit: `f2857245d6934bb98705084dbd96a8138bf675c6`. Current PR #277 head at ledger update: `f2857245d6934bb98705084dbd96a8138bf675c6`.
- Exact-head CI is pending and must be checked before claiming this test passes.
- No production route, runtime import, endpoint, deployment, key/certificate, secret, IAM, AWS/Cloudflare resource, DII database, MIS, replay store, MTS or TradeMate resource was changed. No fourth state authority was introduced.


## 2026-12-17 — Independent signature test diagnostic follow-up

- The first exact-head run for the new Node-native Ed25519 test exposed a failure in the new independent DII profile fixture. The Verification Platform run reported 819 passed, 1 failed, 8 skipped in Identity Core tests; the failed case is the new independent-signature test. This is a test failure, not a production or infrastructure failure.
- The provider/VPC qualification workflow also failed because its qualification job executes the same Identity Core test suite; its log contains the same single test failure. Do not classify this as a Cloudflare/VPC fault.
- Diagnostic commit: `888adc6b30765dd83dd2bf732026fe3c8a2475a3`; it logs the candidate parser's actual signature base so the independent fixture can be corrected. The diagnostic is temporary and must be removed before the PR is considered ready.
- Other workflows on the same DII head were still in progress at the time of this note. The preceding code/test commit `f2857245d6934bb98705084dbd96a8138bf675c6` added the native Node crypto fixture; the latest branch head is re-fetched from GitHub rather than inferred from local state.
- No production route, runtime import, endpoint, deployment, key/certificate, secret, IAM, AWS/Cloudflare resource, DII database, MIS, replay store, MTS or TradeMate resource was changed.


## 2026-12-17 — Independent test key-provider compatibility correction

- Initial independent-fixture runs exposed a test-key integration mismatch: the candidate RFC 9421 library expects a WebCrypto Ed25519 CryptoKey with algorithm metadata during its algorithm/key checks; Node `KeyObject` values alone were rejected before the injected verifier callback ran. This is a test-fixture compatibility issue, not evidence of a cryptographic primitive defect.
- DII and MAS test fixtures now import the generated Node Ed25519 public key as a WebCrypto CryptoKey for the candidate parser's key-resolution contract, while the injected verification callback uses Node's native `node:crypto` Ed25519 verification with the original Node public KeyObject. Signatures are generated using Node's native `node:crypto` implementation.
- DII test commit: `7b32421acf810d5f8d874ea8ac538d368fc0c2f9`. MAS test commit: `995e5f609f01265b919ca2e0c5191d555d5b5e42`.
- Prior failed runs: DII Identity Core suite reported 819 passed / 1 failed / 8 skipped; DII provider/VPC qualification failed because its job executes that same failing Identity Core suite. MAS suite reported 10 passed / 1 failed. Both failures came from the independent test fixture's Node KeyObject being incompatible with the candidate library's key metadata check. The fixture has been corrected; exact-head CI is required to establish the result.
- DII's temporary signature-base diagnostic logging was removed in the correction. Both tests now assert that the candidate parser's reconstructed signature base equals the independently constructed expected base after Node-native Ed25519 verification succeeds.
- Latest DII PR head at this append: `7b32421acf810d5f8d874ea8ac538d368fc0c2f9`. Latest MAS PR #11 head: `995e5f609f01265b919ca2e0c5191d555d5b5e42`.
- No production runtime, endpoint, deployment, key/certificate, secret, IAM, AWS/Cloudflare resource, database, MIS, replay store, MTS or TradeMate resource was changed.


## 2026-12-17 — Independent Node-native Ed25519 interoperability checks passed

### Exact source heads

- DII PR #277 code/test head: `15306d68c4bfaefab2cbc0e9776e008ae9cd7da8`.
- MAS PR #11 code/test head: `995e5f609f01265b919ca2e0c5191d555d5b5e42`.
- Both PRs remain open and unmerged.

### Independent test coverage

- DII accepts a MAS-style request whose Ed25519 signature was generated using Node's native `node:crypto` signer. The test independently reconstructs the expected DII profile signature base, checks that the candidate RFC 9421 parser produces exactly that base, and verifies the signature using Node's native crypto verifier. It then mutates the signature bytes and confirms rejection.
- MAS accepts a DII-style response signature generated using Node's native `node:crypto` signer. Its test independently reconstructs the response signature base, including `@method`, `@authority`, `@path`, content type, content digest and correlation ID from the original request via RFC 9421 `;req` binding; it checks the parser output and verifies with Node's native crypto verifier.
- The candidate package still performs structured-field parsing and signature-base reconstruction. These tests provide an independent signer/cryptographic-verifier oracle and explicit expected-base checks; they are not a complete second RFC 9421 implementation, a formal conformance suite or an independent security audit.
- DII Identity Core suite: **828 passed, 0 failed, 0 skipped**.
- MAS HTTP signature workspace: **11 passed, 0 failed**. MAS core verification workflow completed successfully.

### Exact-head CI

- DII Verification Platform run `50123417926`: success; all 12 jobs passed, including Identity Core, service tests/typecheck, SDK/CLI, parser seccomp x86_64/aarch64, container/Compose, security/SBOM, MTS isolated runtime qualification and production-release-gate verification.
- DII signer Worker configuration validation `50123417960`: success; bundle validation only, no deployment.
- DII provider/VPC qualification `50123417751`: success.
- DII staging runtime smoke `50123417602`: all 3 jobs passed (synthetic provider HTTP smoke, first-party PostgreSQL account-security integration and database-free image build); synthetic qualification only.
- DII production image publisher `50123417669`: qualification passed; publish job skipped.
- MAS core verification `50123230250`: success; includes 11 passing HTTP signature workspace tests.
- Earlier failed runs caused by Node `KeyObject` incompatibility with the candidate library's CryptoKey metadata check are superseded by these successful exact-code-head runs.

### Review and release boundary

- DII PR #277 and MAS PR #11 review submissions and inline review threads were empty at the latest check; no independent review is claimed.
- No production route imports the prototype. No production endpoint, transport deployment, key/certificate, secret, IAM, AWS/Cloudflare resource, database, MIS, replay store, MTS or TradeMate resource was changed. No fourth state authority was introduced.
- PRs remain open and unmerged pending independent review. Production activation remains blocked.


## 2026-12-17 — Transport-neutral MAS–DII orchestration prototype

### Implemented boundaries

- MAS PR #11 adds `sendSignedDiiRequest`: preflights all DII response trust providers before sending; signs the exact outbound request body; calls an injected transport callback; requires the callback to return the response, exact raw response bytes and authenticated peer identity; verifies the DII response and original-request binding before returning. The injected transport must use the approved mTLS channel and derive peer identity from its verified TLS peer. No concrete network client, endpoint path, retry policy, replay cache or persistence is included.
- DII PR #277 adds `processVerifiedMasRequest`: preflights response-signing configuration and response mutability; verifies the incoming MAS request and exact raw body; only then invokes the required `authorizeAndApply` application callback; validates the callback's response descriptor; signs the response with the original request's RFC 9421 `;req` components. It prepares but does not write the response to the network.
- The DII callback is explicitly responsible for DII authorization and the selected identity authority's atomic replay/idempotency semantics before any state change. Neither adapter implements or owns replay/idempotency state.
- Tests prove MAS will not invoke the transport when DII response trust is incomplete, DII will not invoke the application handler for invalid request content or incomplete response-signing configuration, and valid request/response orchestration retains raw-byte and request-binding verification.
- No production route imports either adapter. They remain isolated prototype/test code.

### Source commits and exact heads

- DII PR #277: response-signing preflight `99754201fee182ce663b6486545da4be3273e128`; verified-request pipeline `22c75ea1ca176cd2a157d4407f65ea360878407c`; pipeline and preflight tests `d6244123fdd8b5cdb73cb50001235eaf1e6ba047` (exact code/test head).
- MAS PR #11: signed transport orchestration `8396edd74ce2cffbdd20e3b7fe1e4a34be91ad66`; orchestration test `7d64a711199359f4d7850f3eb287d50a56292c1c`; response-trust preflight `2294df240f1a5bf2cb003db80eaee7de76c5af5e`; preflight test `98e3165e18d2386696fa9a9d59762e4233746251` (exact code/test head).

### Exact-head CI

- DII Verification Platform run `50124798506`: success; all 12 jobs passed, including Identity Core, service tests/typecheck, SDK/CLI, parser seccomp x86_64/aarch64, container/Compose, security/SBOM, MTS isolated runtime and production-release-gate verification.
- DII Identity Core: **831 passed, 0 failed**.
- DII signer Worker configuration validation `50124798321`: success; bundle validation only, no deployment.
- DII provider/VPC qualification `50124798148`: success.
- DII staging runtime smoke `50124798153`: all 3 jobs passed (database-free image build, synthetic provider HTTP smoke, first-party PostgreSQL account-security integration); synthetic qualification only.
- DII production image publisher `50124798434`: qualification passed; publish job skipped.
- MAS core verification `50124844630`: success; HTTP-signature workspace **13 passed, 0 failed**.

### Review and release boundary

- DII PR #277 and MAS PR #11 remain open and unmerged. Latest review checks returned zero independent review submissions and zero inline review threads for each PR.
- This is transport-neutral orchestration only, not a production transport, route, endpoint, key/certificate or deployment. No endpoint path, mTLS PKI, freshness values, replay authority, persistence provider or production key custody was selected.
- No production route, secret, IAM, AWS/Cloudflare resource, database, MIS, replay store, MTS or TradeMate resource was changed. No fourth state authority was introduced.
- Independent security review remains mandatory before production use.


## 2026-12-17 — Transport adapter documentation synchronized

- Updated `docs/architecture/DII-MAS-HTTP-SIGNATURE-PROTOTYPE.md` to describe DII `processVerifiedMasRequest` and MAS `sendSignedDiiRequest`, their injected transport/trust boundaries, and the handler's authorization/atomic idempotency responsibility. DII documentation commit: `2d6c41390198d15ebdd97444e62967fd689f90e1`.
- Updated `docs/architecture/DII-MAS-TRUSTED-SERVICE-CHANNEL-DECISION.md` with the transport-neutral orchestration status and explicit non-actions. DII documentation commit: `df317c6aa36641bc9b1cf8954f2d68b43e49bd8f`.
- Updated MAS `packages/http-message-signatures/README.md` and `docs/security/MAS-DII-HTTP-MESSAGE-SIGNATURE-LIBRARY-ASSESSMENT.md` with the transport orchestration and preflight behavior. MAS documentation commits: `dd72aaad19e277e5e62e43c500e44826edd93dfb` and `53b5ba5d957d93d58aa42120c9b99bfbcf91c92d`.
- Latest PR heads after documentation-only updates: DII #277 `df317c6aa36641bc9b1cf8954f2d68b43e49bd8f`; MAS #11 `53b5ba5d957d93d58aa42120c9b99bfbcf91c92d`. Latest code/test heads remain DII `d6244123fdd8b5cdb73cb50001235eaf1e6ba047` and MAS `98e3165e18d2386696fa9a9d59762e4233746251`; no runtime code changed after the successful exact-head test runs recorded above.
- Both PRs remain open/unmerged with no independent review submissions or inline review threads at the latest check.


## 2026-12-17 — MAS registration readiness audit

- Added `docs/architecture/DII-MAS-REGISTRATION-READINESS-AUDIT.md` (commit `1361904cfe1de61442fec7e8bfd3a0e7a76ae10d`) as a read-only source audit of the merged MAS v0.1 registration contract/service and current DII registration implementation.
- Confirmed DII main's `POST /v1/identities` still calls `IdentityService.register(body)`; that service requires a password, hashes it locally and sends `passwordHash` to its repository. The current `InMemoryIdentityRepository` is explicitly development/test-only process memory and has no durable `registrationRequestRef` idempotency.
- Confirmed the MAS v0.1 contract is credential-free and requires request-reference idempotency, while MAS `IdentityRegistrationService` depends on a durable credential repository whose interface has no production adapter. MAS persistence ADR states no persistence authority is selected.
- Confirmed DII PR #277's `processVerifiedMasRequest` remains test-only and is not imported by the Identity Core HTTP server entry point.
- The six-profile launch gate still lacks a first-party `identity.registration` runner mapping. Registration integration is therefore blocked; do not wire MAS to the existing password-based route, add a new endpoint, use process memory, or introduce a fourth state authority.
- Current DII PR #277 head after audit doc: `1361904cfe1de61442fec7e8bfd3a0e7a76ae10d`. The successful code/test head remains `d6244123fdd8b5cdb73cb50001235eaf1e6ba047` with 831 Identity Core tests passed and all exact-head workflows successful; the new audit/ledger commits are documentation-only.
- No runtime, route, database, provider, IAM, secret, key/certificate, AWS/Cloudflare, MTS or TradeMate changes were made.


## 2026-12-17 — MAS registration orchestration documentation synchronized

- MAS PR #11 now also updates `docs/architecture/MAS-DII-REGISTRATION-ORCHESTRATION.md` (commit `2bb5aa24efadb4e39abb09155f27092dd5eb2ddb`) to record the test-only signed transport helper and the confirmed DII/MAS registration blockers.
- The MAS document now explicitly distinguishes the transport-neutral prototype from a concrete mTLS client, endpoint or production route; it also records the DII password-based route, DII process-memory repository, missing first-party registration runner mapping and unselected MAS persistence authority.
- Latest PR heads: DII #277 `7ec2de398ef99aa9a416a1866b793d4202865cf5`; MAS #11 `2bb5aa24efadb4e39abb09155f27092dd5eb2ddb`. These latest commits are documentation-only; the latest tested code heads and passing CI results are recorded above.


## 2026-12-17 — Registration audit dependency-injection nuance

- Refined DII `DII-MAS-REGISTRATION-READINESS-AUDIT.md` (commit `9ccd1187fcf9cf32a770a559a63893d0676b67c9`) and MAS `MAS-DII-REGISTRATION-ORCHESTRATION.md` (commit `388398a8d13f97ace60a4b2cca0e037a51a3f81d`) to reflect the actual dependency-injected HTTP server boundary.
- The route forwards its body to the injected `identityService.register`; the built-in `IdentityService.register` is password/hash based, but source alone does not prove which implementation a deployed instance injects. The route does not invoke the new MAS signature pipeline or v0.1 schema validator.
- The endpoint state-authority matrix allows configured customer-provider and optional customer-database modes; local memory is development/test only and legacy first-party PostgreSQL is non-default. The blocker is the unqualified first-party runner mapping and absence of proof of atomic registration idempotency across required profiles, not a claim that every configured customer provider lacks such capability.
- Latest PR heads after these documentation updates: DII #277 `9ccd1187fcf9cf32a770a559a63893d0676b67c9`; MAS #11 `388398a8d13f97ace60a4b2cca0e037a51a3f81d`. Code/test heads and successful exact-head CI remain unchanged.

### 2026-12-22 — delegated registration/lifecycle runner path correction

- Revalidated the current eight-profile contract and the customer-owned database × delegated authority priority cell. The positive registration/lifecycle CLI exists at `apps/identity-core/conformance/run-customer-identity-registration-lifecycle-conformance.mjs`.
- Found a concrete execution-path defect: `apps/identity-core/package.json` invoked the CLI under `scripts/`, and `storage-mode-process-runners.mjs` also resolved the delegated lifecycle CLI under `scripts/`. The actual file is under `conformance/`; therefore both the direct npm command and matrix process runner would fail to launch that provider-backed check.
- Corrected the package command to `node conformance/run-customer-identity-registration-lifecycle-conformance.mjs` and corrected the process-runner mapping to resolve the conformance directory entrypoint.
- Added `test/delegated-lifecycle-runner-path.test.mjs` to assert the package entrypoint exists and that the process-backed runner actually launches the conformance-directory script.
- Branch: `fix/dii-delegated-lifecycle-runner-path-mainline`; commits: `5e2d2452ce65a553edcaf281c016332750bb1082`, `2de551529a9849bea455362aa77d6b43e43d074a`, `cfc9156c4da9d1b440c3e3990db4eb28efd1c0e1`.
- This is a DII conformance-tooling correction only. No TradeMate runtime, database, migrations, secrets, infrastructure, MAS, MTS, production endpoint or traffic was changed. The harness remains local synthetic-test only; no qualification claim is made.

- Final PR #397 regression-fixture correction: commit `40c9a125940f5b0b0486c9427c3cd49bcb86d34d` changed the mock process entrypoint to emit a valid JSON report. PR #397 was squash-merged after the exact-head Verification Platform workflow completed successfully; Identity Core reported 1,050 passed and 0 failed. Merge commit: `bd5ad1be985590bc8b52c275c87132f02e7df1de`. Production image publish remained skipped; no deployment or traffic change occurred.

### 2026-12-22 — delegated deletion-worker evidence boundary clarified

- Source comparison with TradeMate confirms the DII harness executes the account-deletion worker's reviewed SQL sequence under `SET LOCAL ROLE trademate_worker` for the same disposable synthetic identity; it does not invoke TradeMate's `apps/api/scripts/process-account-deletions.js` entrypoint.
- The production entrypoint is dry-run by default and requires separate permanent-execution and legal-approval flags. Those flags must not be enabled for DII qualification or used to process a shared database.
- Updated the delegated-authority contract to describe this distinction accurately. The provider-backed harness remains test-only and does not qualify the profile until it executes against the actual TradeMate migrations in an isolated CI database with independently reviewable evidence.
- No TradeMate code, migrations, production worker, DII runtime, MAS, MTS, infrastructure, secrets or traffic were changed.


### 2026-12-22 — first migration-backed delegated registration/lifecycle qualification passed

- TradeMate PR #409, `https://github.com/Iamgetty/TradeMate/pull/409`, pinned the DII conformance runner to immutable DII commit `d110304d8aa10e62a47d38da6ded47d80d6cecd0`; it was squash-merged as `c93ed6013f21b8a5f1c3a8b68de5385e7fb8237d` after every required check passed.
- TradeMate Actions run `51109511551`, latest attempt database-migration job `157838361241`, applied the complete TradeMate migration set to a disposable PostgreSQL test database and executed the DII delegated registration/lifecycle harness against that database.
- Harness report: `passed: true`; all 11 checks passed: positive registration/readback, authentication, cross-tenant denial, suspend/readback, suspended-session rejection, restore/readback, fresh-session restoration, close/readback, closed-auth rejection, DII lifecycle-mutation rejection, and synthetic identity cleanup.
- Post-run database assertions passed: zero remaining raw synthetic identity rows and zero anonymized-account secret residue across sessions, credentials, preferences, notifications, verification codes, reset tokens, login challenges, auth-security records and deletion cancellation-token hashes.
- The test uses generated credentials and a disposable synthetic tenant/database in CI. It does not pass passwords or verifiers to DII. The deletion check exercises the reviewed SQL operation sequence under the restricted worker role; it does not invoke the permanent production deletion-worker entrypoint.
- This qualifies the customer-owned database × delegated identity authority registration/lifecycle conformance path in CI. It does not qualify the other seven profiles, establish production provider/certificate custody, or authorize a production deployment or traffic cutover.
- No production database, DII runtime, AWS/Cloudflare resource, secret/key, MAS, MTS, production worker or traffic was changed.


### 2026-12-22 — qualification record merged; public-history security scan passed

- DII PR #399 (migration-backed delegated registration/lifecycle qualification record) was squash-merged as `49efc214195711dfb916acfefb421fd3fa678a19`. Its documentation-only change records the successful TradeMate PR #409 CI harness result and explicitly limits the result to the customer-owned database × delegated identity authority path.
- DII Verification Platform CI run `51113815562` completed successfully on the PR head. All 11 jobs succeeded, including the production-release-gate verification job; the production image publisher was not run by this workflow and no image publication or deployment is claimed.
- The complete-history security job checked out all Git refs and ran Gitleaks v8.30.1 across `--all`: **6,963 commits scanned, approximately 19.22 MB, no leaks found**. Gitleaks archive checksum verification passed.
- The same security job completed dependency audits for identity-core, verification service, SDK and CLI, generated an SPDX SBOM with Syft, and retained the SBOM artifact. The job concluded successfully.
- Architecture-specific behavior: the x86_64 parser job correctly skipped the ARM64-only full-sidecar step; the aarch64 parser job executed it successfully. Both jobs concluded successfully.
- This is a successful scan of the repository's available Git history/refs at this run. It does not establish that secrets were never exposed outside Git history or replace ongoing monitoring. No secret values were accessed or printed; no credential rotation was performed.
- No production database, DII runtime, AWS/Cloudflare resource, IAM, secret/key, MAS, MTS, production worker or traffic was changed.


### 2026-12-22 — OIDC PKCE and authorization-state replay regression coverage

- DII PR #405, `https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/405`, added synthetic authorization-code tests proving the submitted PKCE verifier hashes to the S256 challenge in the authorization request, the configured redirect URI is preserved in the token exchange, and a consumed authorization state cannot be replayed or trigger a second token exchange.
- Verification Platform CI, provider/VPC qualification, dedicated Worker bundle validation, signer Worker configuration validation and staging runtime smoke all passed on the PR head. The database-free production image build and first-party PostgreSQL security integration also passed.
- The production image publisher's `publish` job was skipped; no image publication or deployment is claimed. No production infrastructure, credentials, databases, runtime or traffic changed.
- This adds regression coverage to the existing authorization-code provider. It does not by itself qualify the complete OAuth/OIDC profile or replace independent audit-witness and production runtime/certificate validation.
- PR #405 was squash-merged as `9ecb9fc8bab22dd192a434967b09a6890cd2dcfe`.


## 2026-12-22 — immutable backup uploader preflight and behavioral regression tests

- PR #425, `fix(dii): preflight immutable state backup bucket`, merged to `main` at `3aa68a65f170add20a3f4f46a63a7aa30f778db5`.
- Exact PR head: `3cfdfe186842843d95e9512ecf02dce6f884d73c`. Squash merge verified successful.
- Added 365-day default retention and fail-closed preflight for enabled S3 versioning, Object Lock enabled, COMPLIANCE mode, and default retention at least as long as the requested per-object retention.
- Required workflow runs passed: `51140152897` verification platform; `51140152639` staging runtime smoke and PostgreSQL integration; `51140152735` provider/VPC qualification (publish skipped); `51140152801` image qualification (publish skipped); `51140153890` Worker bundle validation. No production deployment or infrastructure mutation.
- Follow-up branch `test/dii-backup-uploader-preflight-behavior` at commit `566fc8f6327204165803a94e273e12fdb2b376af` adds executable fake-AWS regression tests proving the uploader stops before any object write when versioning is suspended, default retention is GOVERNANCE, or retention is shorter than 365 days. This exercises the CLI boundary rather than relying only on source-text assertions.


## 2026-12-24 — isolated State Authority signer qualification diagnostics

- Inspected qualification workflow run `51512406221` on `main` at `edd8d988cfbbebd46395244c646e58ac8b235f39`. The isolated probe deployed and authenticated, then received HTTP 503 `SIGNER_QUALIFICATION_FAILED` at signer stage; witness/receipt checks did not execute. Cleanup deleted the temporary probe Worker and cleared its temporary credential successfully.
- Cloudflare architecture inspection confirmed the signer Worker is called by both the isolated and prior State Authority Workers and delegates to the isolated native-signer canary service binding. No deployed binding or production traffic was changed.
- Source review found that the signer qualification helper already classifies native/KMS upstream failures, but the State Authority's response allowlist omitted the KMS diagnostic family, and the probe discarded the nested safe diagnostic. The root KMS failure is therefore not yet established; do not infer an IAM, secret or key fault from HTTP 503 alone.
- Opened DII PR #448, `https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/448`, branch `diagnostics/dii-signer-upstream-cause`, head `1cdc2e9ddf02c7ea5e8cafaec209d10d8487fe76`. Changes: add only the fixed allowlisted KMS/native diagnostic codes to the State Authority qualification response; forward only the allowlisted code plus HTTP/error code through the temporary probe. No response bodies, secrets, key IDs, signatures, hashes, receipt identifiers or customer data are exposed.
- PR #448 was open at the latest check. No check runs or commit statuses had been reported yet; do not merge until required checks and review conditions are satisfied.
- No production deployment, route/traffic change, secret/key/IAM mutation, database change, infrastructure mutation, MTS change or TradeMate change was performed.


## 2026-12-26 — NP-01 DII production-host evidence and repeatable read-only inventory

- PR #526, `fix(dii): enforce non-persistent runtime logging defaults`, merged to `main` as `9a9b46f3f27010053b7d46ff9d7e26e85a1418ef`; exact source head `f84a86cb824377f69dd7a3ae5fe9ea82f8e5b0af`. It changed DII application defaults, both production Compose profiles, and the dedicated tunnel unit. It did not apply those templates to the running host.
- Owner-authorized read-only SSM command `58f00710-0344-43e2-9ae1-422347cb661b` ran against DII host `i-0ecdbd413082e2c08` in `eu-north-1`, response code 0.
- Effective runtime findings: Docker daemon default `json-file`; every running container returned by the DII name filter used `json-file`, including the DII tunnel and identity candidate/release containers. `cloudflared-dii.service` is active with stdout/stderr directed to journald. The DII IPv6 egress unit is active with stdout to journald and stderr inherited. No DII identity systemd service was listed.
- Journald's effective drop-in sets `Storage=none` and disables syslog/console/wall forwarding, but `journalctl --disk-usage` reports 12.7 MB of journal files. No event contents were read, so their age/write status is unknown.
- NP-01 remains open: running container and tunnel settings do not yet match PR #526's repository templates. No production configuration change was made. No logs, environment values, secrets, keys, customer data or request payloads were accessed. No MTS resources were changed.
- Follow-up repository-only work: add `apps/identity-core/deploy/ssm/DII-ReadOnly-Observability-Qualification-Document.json` and a test that constrains it to fixed, sanitized metadata inspection. This SSM document is not deployed to AWS and has not been executed. No SSM document or IAM resource was created/updated in AWS.
- Branch: `feat/dii-readonly-np01-host-qualification`. Initial commits: `6cf3afb8c35e50e32965b5bc43c6c385d800b37c` (fixed read-only document) and `bb8120ddff676d24c701a30a55bcf2906fe0e506` (document safety test). CI and review results are pending until PR creation.


## 2026-12-26 — NP-01 authorised DII tunnel remediation

- Owner authorized DII-only production remediation on DII EC2 `i-0ecdbd413082e2c08` in `eu-north-1`.
- Installed the merged PR #526 canonical `cloudflared-dii.service` template into the release checkout and `/etc/systemd/system/cloudflared-dii.service`; preserved the previous unit at `/etc/systemd/system/cloudflared-dii.service.pre-np01-20261226`.
- Restarted only `cloudflared-dii.service`. Verified active/running, systemd stdout/stderr both `null`, tunnel container Docker logging driver `none`, and attachment to the DII private and IPv6-egress networks.
- Cloudflare API read-back: `metadusk-dii-production-vpc` healthy, one active connection after restart.
- Identity candidate remains healthy on the unchanged staging image `staging-main-33bcd72` with `json-file`. A guarded same-image recreation aborted at its configuration-preservation preflight before cutover; original container remained running and no logs were deleted.
- DII email-egress remains healthy with `json-file`; its temporary Compose file was unavailable, so it was not recreated. Two older DII release containers remain untouched.
- DII IPv6-egress systemd unit still uses journald output; it was not restarted because the egress network also carries the TradeMate customer DB-egress workload. TradeMate DB-egress was not modified. No MTS resource was changed.
- No daemon-wide Docker default, AWS CloudWatch retention/KMS, existing logs, secrets/keys, IAM, application image/version, environment, database, route, VPC target, DNS or traffic setting was changed. No log contents were read or deleted. NP-01 remains OPEN.
- Repository documentation update branch: `docs/dii-np01-tunnel-remediation-evidence`; PR and head SHA to be recorded after creation.


## 2026-12-26 — first-party production deployment path implementation

- Repository baseline: `main` at `07a1880939dfb53570c5348342f9e759ed1ae256`. Read root `AGENTS.md`, the consolidation ledger, first-party Compose files, first-party runtime environment template, first-party installation guide, qualification harness, delegated deployment helper, and launch roadmap before changes.
- Implemented on branch `feat/dii-first-party-release-deployment-2026-12-26`, current head `57d1c3a52c1ee60947af30e81dc59cd60e050e8b`.
- Added `apps/identity-core/deploy/scripts/deploy-dii-first-party-production.sh`: dry-run by default; apply requires a separate invoking-shell approval; eu-north-1-only; root-owned protected config files; immutable dedicated-ECR digest and exact source SHA; SLSA provenance and SPDX SBOM verification before image pull; first-party-only Compose; static preflight; DII-dedicated egress startup with database proxy mode explicitly disabled; real first-party provider qualification; readiness health check; rollback to a prior immutable image where one is present.
- Added `apps/identity-core/deploy/identity-first-party-image.env.example` as a non-secret image/source/bind-address pointer.
- Added `apps/identity-core/test/deploy-dii-first-party-production.test.mjs` to constrain profile isolation, immutable artifact/attestation ordering, approval gates, qualification-before-API ordering, no Cloudflare/MTS route mutation, and Bash syntax.
- Updated `apps/identity-core/deploy/DII-FIRST-PARTY-PRODUCTION-INSTALLATION.md` with the helper and protected image-pointer procedure.
- No production command was executed. No image was published or pulled; no host files, containers, AWS, Cloudflare, VPC services, Worker bindings, routes, DNS, IAM, keys, secrets, customer database, MTS or TradeMate resources were changed.
- Test status at ledger update: tests are added but have not yet run in this environment; exact-head GitHub Actions results are pending PR creation. Do not claim deployment or production qualification from this code change.
- Scope note: helper only implements the PostgreSQL-backed first-party profile already defined by its Compose files. It does not imply standalone or MIS qualification and does not change the eight-profile release contract.


- PR #529 follow-up hardening, branch head before this ledger update `4160bae07214ced4d0eee967db7d478b2dbfa822`: the deploy helper now compares the runtime and egress workload role, OIDC issuer, workload KMS key ID and KID; requires the egress allowlist to contain active, next and workload-signing keys; and rejects TradeMate RDS variables in the first-party egress file. The regression suite now checks these boundaries. The first-party egress database-disabled setting is checked in both its env file and Compose contract.
- PR #529: `https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/529`; exact current PR head to be refreshed after this ledger commit. Required CI runs for the initial PR head started; the latest head's exact workflow conclusions remain pending. No merge or production action is claimed.


- PR #529 is open against `main`; latest head at this update: `f3a6908be56e7a16393e240b9bb6b15b4ecd1ce8`. Initial image-publisher test run `52017128582` exposed an overbroad test assertion that treated a harmless Cloudflare comment as a routing mutation. The assertion was narrowed to actual mutation markers; follow-up hardening also added runtime/egress OIDC-role and key-allowlist parity checks. The latest exact-head workflow set has started; no passing result is claimed yet.


## 2026-12-30 — canonical DII launch path and legacy deployment cleanup

- Repository baseline: `main` at `2b0ecb8b840aae8b19f04369902c185ad3bdfcc7` (after PR #615). Work is isolated on `cleanup/dii-canonical-audit-path`.
- Replaced the stale canonical launch document that still described the pre-PR #600 source/runtime mismatch with a single audit-oriented connection graph: public DII API -> dedicated DII edge -> DII-only VPC origin -> API; DII API -> dedicated State Authority route -> signer and independent AWS witness; separate private MAS registration/authorization listeners.
- Explicitly recorded the current Workers.dev limitation: public edge is not the MAS mTLS channel; tracked edge rejects public MAS routes, and the source merge does not claim the live Worker is deployed.
- Disabled legacy `first-party-production` (PostgreSQL/local credential composition) and process-memory `standalone` as production runtime profiles. The only supported first-party production selector is `first-party-standalone`; delegated production remains a separate supported profile.
- Removed the superseded PostgreSQL first-party installer, Compose overlays, env template, installation guides and tests that enforced that obsolete deployment path. Extracted the reusable State Authority witness probe into a purpose-named module and retained its security regression tests.
- No production or infrastructure changes. CI and review are pending; no deployment or launch readiness is claimed.

- Follow-up hardening on the same cleanup branch: self-hosted preflight now rejects the retired PostgreSQL first-party and process-memory standalone profiles directly (not only through the main entrypoint); the image publisher comments and production Dockerfile now describe the shared image correctly and explicitly state that delegated Compose does not deploy first-party standalone.

- Removed the retired `first-party-postgres-integration` CI lane: it exercised the legacy DII-local PostgreSQL account-security profile, which is no longer an approved production runtime because MAS owns credentials and authentication sessions. Customer-owned database adapters remain separately scoped and are not removed by this change.

- Final preflight cleanup removes the unused legacy PostgreSQL and memory-production validators and their obsolete fixtures; the regression suite now checks the single retirement rule for both aliases.

- Removed the remaining PostgreSQL-first-party preflight test cases. First-party preflight regression coverage now targets the supported State Authority profile, while the retired PostgreSQL path is tested only as a rejected legacy selector.

- PR #616 was squash-merged to `main` at `dec74dbae6b10a46472cd281c200a93988cf4982` from reviewed head `cfce2f09bb43d8f421e4db103ea9540e65559510`. Exact-head Verification Platform run `52728258307` completed successfully: all 18 executable checks passed; the image publisher job was skipped as expected for a pull request. Additional DII publisher, provider/VPC, signer, production-provider-config and staging-runtime checks also completed successfully. No image was published and no production deployment or infrastructure change occurred.
