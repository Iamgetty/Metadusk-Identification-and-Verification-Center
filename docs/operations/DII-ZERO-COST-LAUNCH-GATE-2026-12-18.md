# DII zero-cost launch gate — verified position

**Review date:** 2026-12-18  
**Repository base:** `main` at `48c49dcc202fd8dd1ef1006f6181eec34bae747a`  
**Disposition:** **NOT READY FOR PRODUCTION LAUNCH**  
**Change type:** Read-only repository and Cloudflare inventory; this document only.  
**Cost rule:** No new monthly paid infrastructure. Do not use paid fallbacks, paid plan upgrades, or weaken security to claim zero cost.

## 1. Product and authority boundaries

DII launch scope is the cross-product of three customer storage modes and two identity-authority models (six cells):

- Storage: standalone/no customer database; customer-owned database; Metadusk MIS.
- Identity authority: delegated/customer-authoritative; first-party/Metadusk-authoritative.

DII Identity Core must remain database-free. It owns identity policy and lifecycle decisions, proofing/verification decisions, organization relationships and authorization policy. MAS owns password verifiers, passkeys, MFA factors, authentication challenges, sessions, refresh tokens, token issuance/signing/validation/revocation and JWKS. MIS is storage/protocol metadata only; it is not an identity or credential authority. MTS remains separate and transient.

The unmerged draft DII PR #278 records an owner-approved-in-principle direction for a separately operated durable identity-state service for **standalone + first-party only**. That direction does not select a database, cloud product, API, topology or deployment. It does not authorize a DII database or make the service a fourth customer storage choice. The MIS + first-party cell remains unresolved in that draft. The draft is not merged and has no reported check runs.

## 2. $0/month constraint and durable-state blocker

The $0/month infrastructure requirement is binding for new work. The following must not be introduced for DII without a later explicit change to the cost policy:

- Aurora/RDS PostgreSQL or other paid database capacity;
- customer-managed KMS keys or paid signing services;
- API Gateway, NAT gateways, VPC endpoints, paid backup/PITR, paid secrets storage or paid observability;
- paid Cloudflare plans, Workers upgrades, paid capacity modes or automatic paid fallbacks.

Free-tier claims are not sufficient. Before any candidate can be selected, verify the actual account's eligibility, remaining allowance, aggregate usage, request/capacity envelope, quotas, backup/restore, privacy deletion, tenant isolation and key recovery. If those guarantees cannot be delivered at $0, the affected profile stays blocked. Do not silently use process memory, Durable Objects, KV, object storage or another unapproved store as a substitute.

**Current decision:** no production durable-state backend is selected for standalone + first-party. The Aurora implementation in DII PR #280 is not eligible for provisioning under the $0 rule. The DynamoDB candidate documents in PR #281 are qualification notes only; they do not establish free-tier eligibility, RLS-equivalent tenant isolation, audit immutability or compliant backup/restore.

## 3. Repository and cross-service status

| Workstream | Latest observed position | Launch meaning |
|---|---|---|
| DII main | `48c49dcc202fd8dd1ef1006f6181eec34bae747a` | Current base for new work. |
| DII PR #278 | Open draft, docs-only, no check runs reported | Records standalone-first-party state-service direction and unresolved DII–MAS registration questions; not an approved implementation contract. |
| DII PR #277 | Open, unmerged; all reported checks on head `06e878be381dcfc3363ca705b6624b93c8f5e0a3` passed; publish skipped | Isolated RFC 9421/9530 verifier prototype only. It is not imported by the Identity Core runtime, does not provide replay protection or authorization, and is not a production service channel. |
| DII PR #280 | Open, unmerged; its reported checks passed | Aurora-backed identity-state implementation candidate; provisioning is blocked by the $0 rule. Do not merge or deploy it as a way around the cost decision. |
| DII PR #281 | Open draft, stacked on PR #280 | DynamoDB qualification documents only; stale base and not a production backend decision. |
| MAS PR #13 | Open draft, unmerged | Durable enrollment/credential foundation; no production infrastructure. |
| MAS PR #14 | Open draft, stacked on PR #13; both observed unit-test check runs passed on head `f44f39e690fc3e98ee8d11e9341480f9dd795b4b` | Runtime composition only; requires an injected DII registrar and does not define a public endpoint or DII transport. |

### DII–MAS protocol blockers

- The pinned DII–MAS v0.1 registration message is credential-free, but the source audit found a scope mismatch: DII idempotency binds tenant + client + request reference; current MAS enrollment lookup/uniqueness omits client ID.
- MAS currently calls DII before it durably commits the password verifier. A failure between DII success and MAS credential commit can permit a changed password on retry. PR #13's enrollment-intent design addresses this candidate failure window but is not an approved v0.2 protocol.
- Shared canonicalization, normalization rules, MAC/key lifecycle, retry state machine, transport authentication and recovery semantics remain design questions. The v0.2 documents are proposals, not normative contracts.
- The legacy password-bearing DII registration route must not be reused for MAS registration.
- Do not invent an HTTP endpoint, status, service identity, mTLS trust root or signing-key custody arrangement. Approve the joint contract first, then implement both repositories against the same golden vectors.

## 4. Six-cell conformance position

The launch requirement is six profiles × 18 shared capability checks (108 profile/check combinations). The repository does contain a shared evaluator, six-cell runner, process-backed runner orchestrator and matrix CLI. These are real coverage/execution components, correcting the older inventory's broader wording that no shared-matrix runner exists. However, the orchestrator currently maps only seven granular runner families (identity-provider, account-security, metadata, rate-limiter, signing, OIDC-provider and WebAuthn); that does not cover all 18 required checks, and the existence of the CLI does not mean the six real provider profiles have been executed or qualified.

The current gap register identifies missing executable coverage for identity proofing, identity lifecycle, session expiry, audit history, privacy export and privacy deletion. First-party registration is additionally blocked by a more fundamental ownership violation discovered during source inspection:

- `apps/identity-core/src/http-server.mjs` accepts `POST /v1/identities` and passes the request body to `identityService.register()`.
- `apps/identity-core/src/identity-service.mjs` requires a password, hashes it locally, and passes `passwordHash` to the identity repository.
- `apps/identity-core/src/identity-repository.mjs` persists `passwordHash` in the DII identity record.

This conflicts with the approved boundary: MAS owns password verifiers and credential enrollment/authentication; DII must create identity subject state without receiving or persisting password material. It also means the current delegated registration-rejection check cannot be repurposed as first-party registration evidence. Before first-party registration can be qualified, the joint DII–MAS contract must define an authenticated credential-free hand-off, DII registration must remove password input/hash/persistence, and negative tests must prove passwords, hashes, passkeys, MFA factors and session credentials never enter DII records, metadata, logs or reports.

The evaluator intentionally leaves `productionQualified=false`; even a complete synthetic parity report cannot approve production. Do not mark a cell passed from source-file presence, mocks, manually authored booleans, or a different cell's evidence. Each cell must execute its actual provider path with synthetic fixtures and retain exact run provenance.

## 5. Live Cloudflare read-only observations — 2026-12-18

- Account inventory returned the dedicated DII tunnel `metadusk-dii-production-vpc` as **inactive**, with zero connections.
- The shared `metadusk-identity-vpc` tunnel was healthy with eight connections. That does not prove the dedicated DII origin is serving requests.
- The dedicated tunnel's configured ingress includes `dii-aws-oidc-prod.trademate.cfd` and `dii-aws-oidc-token.trademate.cfd` to `http://10.82.7.98:8788`, followed by a 404 catch-all. The tunnel is inactive, so this is configuration evidence only.
- The deployed `metadusk-dii-state-authority` Worker has a Durable Object namespace binding named `TENANT_STATE` (class `DiiTenantState`). Its workers.dev subdomain is disabled, and no DII Worker route or Worker custom domain was returned by the read-only inventory. This is the old Durable Object/SQLite path previously marked superseded and disallowed. **Do not route identity traffic to it, expand it, or treat its deployment as a qualified state authority.** Do not delete it as part of this work.
- The `metadusk-identity` gateway Worker has DII and MTS VPC service bindings. Do not alter its MTS binding, MTS routes or MTS infrastructure while working on DII.

No Cloudflare configuration, route, tunnel, Worker, secret or deployment was changed.

## 6. AWS visibility limitation

Read-only inventory calls for EC2, RDS, Lambda, DynamoDB, ECR, SSM, ECS, CloudFormation and Secrets Manager were denied by an AWS Organizations service-control-policy explicit deny across the regions queried. This means the current AWS DII resource inventory, free-tier eligibility, service usage and billing position could not be verified in this session.

Do not infer that resources are absent, and do not attempt to bypass the service-control policy. A properly authorized read-only inventory role or owner-provided exported inventory is required before any AWS launch decision.

## 7. Release blockers and safe work order

1. **Cost and authority decision:** complete a candidate comparison for standalone + first-party that proves tenant isolation, atomic registration, audit integrity, privacy deletion, backup/restore, key recovery and free-tier eligibility at $0. If no secure zero-cost candidate passes, keep this cell blocked.
2. **Joint DII–MAS contract:** approve v0.2 applicability, tenant/client/reference scope, canonicalization, shared golden vectors, request/response authentication, replay/idempotency and crash recovery. Only then implement the same contract in DII and MAS.
3. **MAS durability:** finish the enrollment-intent and credential repository contract, atomic completion/outbox, concurrent uniqueness and restart recovery. Benchmark Argon2id and ensure quota exhaustion fails closed.
4. **Six-cell qualification:** close each missing runner mapping and execute all six actual provider combinations. MIS cells remain blocked until MIS itself has a real production-qualified API/SDK, secret separation and conformance environment.
5. **Operational evidence:** obtain authorized AWS inventory and cost/free-tier evidence; verify the actual DII origin, dedicated tunnel, image provenance, health/readiness, backup/restore, incident response and rollback.
6. **Independent acceptance:** complete independent security/privacy review, legal/data-flow acceptance and operational ownership. Critical/high findings block release.
7. **Controlled release:** only after exact-head CI, review, artifact provenance and every selected launch cell passes, request explicit approval for production deployment and separate route/customer activation.

## 8. Actions not performed

No merge, deployment, production cutover, AWS provisioning, IAM change, Cloudflare route/tunnel/Worker change, key/secret creation, customer database connection, data migration, live identity processing, or MTS/TradeMate change was performed. This document does not authorize any of those actions.


## 9. Cross-repository registration work added after the initial review — 2026-12-18

### DII v0.2 canonicalization implementation

DII PR #284 ([feat(dii): add v0.2 registration canonicalization](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/284)) adds a pure DII-side canonicalization helper, a copy of the shared owner-approved 109-byte registration vector, and tests for exact bytes, identity normalization, malformed Unicode, prohibited controls and credential-bearing extra fields. Its exact head `a4668aa07e9c4d60b9ecf99d6c2d2b5d787ea624` completed all reported checks successfully; the publish job was skipped and the production-release gate passed. The helper is not wired to the HTTP server, identity repository, MAS transport or production runtime. This does not resolve the legacy password-bearing DII registration route.

### MAS enrollment intent and shared canonicalization

MAS PR #13 ([feat(mas): add zero-cost-target authentication persistence foundation](https://github.com/Iamgetty/Metadusk-Authentication-System/pull/13)) now includes:

- The same v0.2 framing and normalization behavior as DII, with an exact implementation-to-golden-vector assertion.
- A full tenant + client + request-reference completion lookup key, matching the enrollment-intent scope. Legacy v0.1 tenant + reference lookup remains isolated for existing callers.
- Negative tests for prohibited controls, malformed Unicode, credential-bearing identity attributes and invalid scope identifiers.
- Corrections to the DynamoDB Local integration test so it verifies the new full-scope lookup rather than trying to reuse the legacy unscoped credential-write path.

Exact head `0749d09eabbb2d1e2afad462a6f3d28baa7a259f` completed both reported unit-test runs successfully, including the ephemeral DynamoDB Local integration. The PR remains draft and unmerged. The tests do not prove actual AWS free-tier eligibility, backup/restore, production IAM, Cloudflare Worker/Access configuration, or a deployed MAS/DII service channel.

### Remaining cross-service registration blockers

1. The shared v0.2 helper/vector is implemented in both branches but not yet integrated into a credential-free DII registrar backed by an approved identity authority.
2. The DII legacy `POST /v1/identities` path still accepts password material, hashes it and persists a password hash. It must not be used by MAS. Removing or replacing that path requires a coordinated compatibility/migration plan so existing DII consumers are not broken.
3. The MAS DII registrar remains injected; there is no approved concrete HTTP endpoint/adapter. The trusted channel decision still requires PKI/key custody, service identities, freshness/replay parameters and independent security review.
4. MAS durable enrollment is branch-only. Its AWS/Cloudflare free-tier eligibility and account consumption are not verified; AWS inventory remains blocked by the organization SCP.
5. The shared six-profile conformance matrix remains unqualified. v0.2 person-registration applicability is not universal: delegated profiles remain customer-authoritative, customer-owned first-party needs a qualified adapter, and MIS + first-party remains unresolved.

No production route, worker, tunnel, key, secret, AWS resource, DII/MAS runtime, MTS service or TradeMate service was changed. No merge or deployment was performed.


## 10. Exact-head status refresh — 2026-12-18

- DII PR #284 current head `6a8b0c09b6df9e36349de91433db5ce77fc097d9`: all 18 reported checks passed; publish was skipped; the production-release gate passed. The PR remains draft/unmerged.
- MAS PR #13 current head `ca8abc32073659ad0e9f4b8b6e83b567233bcce5`: both reported unit-test runs passed, including the local DynamoDB integration. The PR remains draft/unmerged.
- MAS PR #14 current head `b49f9de69020a1648a91bb8d42a1f2ad6c42cc71`: runtime composition environment variable corrected to `MAS_BINDING_ENDPOINT`; both CI runs were still in progress at this refresh. It remains draft/unmerged and stacked on PR #13.
- The DII registrar service and MAS runtime composition remain separate injected boundaries. There is still no production DII HTTP adapter, no approved configured service identity/key/certificate set, and no production registrar repository implementation.
- Passing PR checks do not qualify the six DII storage/authority profiles, AWS/Cloudflare free-tier eligibility, backup/recovery, the dedicated DII tunnel, or production deployment.

All changes remain branch-only. No production route, runtime, secret, key, AWS resource, Cloudflare configuration, MTS service or TradeMate service was modified.


## 11. Live status refresh — 2026-12-18 11:35 UTC

### Exact repository and CI observations

- DII PR #284 remains open, draft and unmerged at head `6a8b0c09b6df9e36349de91433db5ce77fc097d9`. Its reported pull-request workflow runs completed successfully, including the DII verification, provider/VPC qualification and staging smoke workflows. This validates the branch checks only; it does not establish a production DII registrar repository, endpoint, transport or six-profile qualification.
- MAS PR #13 remains open, draft and unmerged at head `ca8abc32073659ad0e9f4b8b6e83b567233bcce5`; its reported core verification completed successfully, including ephemeral DynamoDB Local integration.
- MAS PR #14 remains open, draft and unmerged at head `b49f9de69020a1648a91bb8d42a1f2ad6c42cc71`; its reported core verification completed successfully after the runtime endpoint environment name was aligned to `MAS_BINDING_ENDPOINT`. The same runtime composition is already present on MAS main, so PR #14 is not evidence of a missing main-branch capability and should be reconciled before merge.
- A separate MAS main push workflow for commit `725d158480575cc4d3db6f7421ad1d8775338da4` failed in the `unit-tests` step. The PR #13/#14 branches pass their current reported tests, but main's failure must be investigated and resolved before release; do not treat passing stacked PR runs as a substitute for green main.
- DII PR #282 itself remains draft and unmerged. Its base was recorded at `48c49dcc202fd8dd1ef1006f6181eec34bae747a`; rebase/merge readiness must be re-evaluated against current main before any merge.

### Cloudflare deployed-worker observation

A fresh read-only architecture inspection of `metadusk-dii-state-authority` confirms that its deployed version still has 100% deployment allocation and a `TENANT_STATE` Durable Object binding to `DiiTenantState`, and an outgoing `DII_SIGNER` service binding. Its workers.dev hostname is disabled. This is the previously superseded/disallowed Durable Object state-authority path, not an approved DII identity repository. Do not route DII or MAS identity registration through it, expand it, or delete it without a separate explicit decision. The inspection is configuration evidence, not evidence of live traffic or production qualification.

### Unchanged blockers

- DII's legacy password-bearing `POST /v1/identities` route remains a compatibility/migration blocker.
- DII PR #284's registrar is an injected service boundary only; no durable production repository adapter or approved MAS→DII authenticated transport has been selected.
- The six storage/authority profiles remain unqualified; the standalone + first-party durability decision and MIS + first-party profile remain unresolved.
- AWS account inventory/free-tier eligibility and backup/restore evidence remain unavailable because the AWS Organizations SCP denies the required read-only inventory calls.
- No production route, Worker, tunnel, secret, key, AWS resource, customer database, MAS/DII runtime, MTS or TradeMate configuration was changed. No merge, deployment or provisioning was performed.


## 12. Repository contract and MAS CI root-cause follow-up — 2026-12-18

### DII repository contract test suite

DII PR #285 ([test(dii): add durable registration repository contract suite](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/285)) adds a reusable test suite for actual DII registration repository adapters. It exercises atomic create, idempotent retry, changed-payload conflict, client-scope isolation, concurrent single-subject behavior and recovery through a fresh adapter instance. The included shared-map fixture validates only the contract harness; it is explicitly not durable storage and does not qualify any DII launch profile. PR #285 is draft and stacked on PR #284. Corrected exact head `d9c086e493d6ac55ac9ad5816f7e8437702b774d` completed production-image qualification successfully in workflow run `50277921394`; publish was skipped. The test double still does not qualify a durable provider.

### MAS main CI failure diagnosed

The failed MAS main workflow on commit `725d158480575cc4d3db6f7421ad1d8775338da4` was not a behavioral test assertion. Node failed to import:

`packages/authentication/src/dynamodb-enrollment-intent-repository.mjs`

That module is imported by the runtime-composition file already present on MAS main, but the module itself is absent from main. The same incomplete composition also references the Cloudflare binding provider, which is present on the PR #13 branch but absent from main. The job reported 40 passing tests and one test-file import failure; the package's remaining suites passed.

This indicates a partial runtime-composition change on MAS main without its required adapter dependencies. PR #13 contains the missing candidate modules and related tests/configuration, but is a large, divergent draft branch. Do not merge it wholesale solely to repair this failure. The minimal safe repair must be reviewed as a separate change, preserving the $0 constraint and ensuring no provisioning/deployment occurs. The current DynamoDB adapter is only a code candidate; its actual free-tier eligibility, backup/restore, IAM, and runtime readiness are not established.

No MAS files were modified during this diagnosis. No workflow was rerun, no merge was performed, and no infrastructure or production service was changed.


### MAS PR #15 exact-head CI result

MAS PR #15 head `3d5a84eea7679e094d9ea6da01d74c4b263c71d0` completed the MAS core verification workflow successfully. Dependency installation and the complete workspace test step passed. PR #15 remains draft and unmerged. This resolves the observed main-branch runtime-composition import/test defect on the proposed branch, but main remains unchanged until review/merge. It does not qualify concrete persistence, audit, transport or production infrastructure adapters.


## 13. Credential-free HTTP boundary and caller inventory — 2026-12-18

### DII PR #286

DII PR #286 ([feat(dii): add credential-free MAS registration HTTP boundary](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/286)) is a draft stacked on PR #284. It adds a separate `POST /v1/mas/identities` route and an injected `DiiMasRegistrationHttpAdapter`. The service-channel adapter authenticates before the HTTP server reads the JSON body; the trusted caller is not taken from request JSON. The route uses the credential-free `DiiMasRegistrationService`, maps registration outcomes to HTTP responses, and returns 503 when no adapter is configured. The legacy `POST /v1/identities` route is preserved unchanged.

The first exact-head CI run exposed a normalized-identity variable scope defect and failed four tests. That defect was fixed. Corrected head `7dc0a3b490350eca9ad862a08a73be79a84fde4a` passed the complete DII test suite, production Compose validation, and production image build/inspection in workflow run `50279099604`. The publish job was skipped. PR #286 remains draft and unmerged.

This is **only an injection boundary**. No concrete Cloudflare Access JWT validation, mTLS, certificate/key custody, service identity, replay/freshness control, or production service-channel implementation is included. The DII runtime does not instantiate the adapter; without explicit wiring the route remains 503. No production route or runtime is changed by this PR.

### Caller inventory findings

- DII main still has the legacy `POST /v1/identities` route, which calls `identityService.register(body)`; that service hashes and stores password material.
- TradeMate main currently exposes its own `POST /api/auth/register` path in `apps/api/src/module.ts`. The implementation hashes the submitted password and writes its own `users`, `user_credentials` and `user_sessions` records. The inspected TradeMate main source does not show a call to the DII registration route. Its current registration flow must not be broken or switched to DII without a separate delegated-identity migration and customer-provider qualification.
- MAS main's `IdentityRegistrationService` accepts an injected `identityRegistrar` and calls `registerIdentity(registration)`, but the inspected main source contains no concrete HTTP registrar/client for the new DII route. MAS PR #15 repairs runtime composition through explicit injected ports; it does not implement the DII HTTP client or trusted transport.

### Current release implication

The new endpoint does not replace existing registration callers. The caller inventory is source-based and does not yet establish every external SDK, deployed client, integration or customer configuration. Keep the legacy route operational until a full caller inventory, coordinated MAS/TradeMate migration, durable DII repository and independently reviewed service channel are complete.

No production code, route, infrastructure, key, secret, database or deployment was changed. No PR was merged.
