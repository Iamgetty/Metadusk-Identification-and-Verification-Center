> **AUTHORITATIVE RECONCILIATION — 2026-12-21.** This addendum supersedes conflicting profile counts, storage-authority exclusions and historical status statements below. The current architecture decision in `apps/identity-core/deploy/DII-STANDALONE-PORTABLE-CREDENTIAL-ARCHITECTURE.md` defines **four storage/state arrangements × two identity-authority models = eight launch profiles**. The six-profile matrix below is historical and must not be used as the current launch scope.
>
> **Binding cost decision:** the owner requires sustained infrastructure spend of exactly **USD 0.00**. This is stricter than “no new monthly paid infrastructure.” No paid service, paid usage, paid overage, temporary credit, free trial, automatic paid fallback, or unverified free-tier allowance is acceptable. No AWS or Cloudflare resource may be provisioned, resized, activated, or routed as part of this zero-cost work.
>
> **Eight-profile matrix (current scope):**
>
> | Storage/state arrangement | First-party authority | Delegated authority | $0 disposition |
> |---|---|---|---|
> | Standalone | Unqualified | Unqualified | No DII/MIS/State Authority persistence; only safe stateless capabilities may be considered after explicit conformance. |
> | Customer-owned database | Unqualified | Unqualified | Customer may pay and operate its own database, but DII runtime, network, signing and support costs still require a verified $0 operating model. |
> | MIS | Unqualified | Unqualified | MIS is not production-qualified; no dependency may be enabled until its own sustained $0 cost and controls are proven. |
> | DII State Authority | Unqualified | Unqualified | Architecturally valid as an explicit fourth arrangement, but no provider/runtime is approved under the $0 rule. |
>
> **State Authority clarification:** the 2026-12-18 architecture reinstates DII State Authority as an explicit fourth arrangement and requires eight profiles. That supersedes the older six-cell description and older blanket exclusion. It does **not** approve the deployed Durable Object/SQLite Worker, its S3 backup, or any AWS/Cloudflare service for production. Existing resources must remain isolated and unused for customer identity traffic until account plan, actual usage, sustained pricing, isolation, atomicity, audit, privacy deletion, recovery, key custody and operational controls are independently proven at exactly $0. The backup evidence merged in PR #341 proves snapshot integrity only; it does not establish a zero-cost, production-capable restore design.
>
> **Credential boundary:** DII remains the logical identity/policy authority; MAS owns passwords/verifiers, passkeys, MFA factors, authentication challenges, sessions, refresh tokens, token issuance/validation/revocation and JWKS. DII first-party production must fail closed while the authenticated MAS registration, session/token and authorization contracts are incomplete. Do not restore legacy DII password/token flows as a shortcut.
>
> **Current disposition:** NOT READY FOR PRODUCTION. No profile is marked qualified by this document. The eight profiles × 18 capabilities represent up to 144 profile/check combinations, but actual provider/runtime execution and exact-head evidence are required; source presence, mocks, synthetic reports and local replay tests do not qualify production. Keep production release, image publication, deployment, customer routing and live identity processing disabled.
>
> **Cost evidence required before reconsideration:** read-only Cloudflare plan/usage and billing evidence plus AWS Organizations-authorized resource/Cost Explorer evidence for every account, region, resource, storage object, request, transfer and retained backup. The current AWS Organizations SCP blocks the required inventory, so current AWS spend and free-tier eligibility are unknown. Do not infer $0 from inaccessible billing data.
>
> **Safe work allowed under this decision:** repository-only implementation, local synthetic tests, architecture/security documentation and read-only checks that cannot activate paid usage. Preserve the existing MTS and shared tunnel topology. No production mutation is authorized by this addendum.

>
> **Fresh operational recheck — 2026-12-22 (read-only):**
> - Cloudflare production Worker `metadusk-identity` is deployed at 100% and has a live `DII_BACKEND` VPC-service binding. Its DII backend service is `metadusk-dii-identity-api` (HTTP port 8788) on the dedicated DII Cloudflare Tunnel `metadusk-dii-production-vpc`; Cloudflare reports the tunnel healthy with four active connector connections. The state-authority Worker is deployed and bound to its tenant Durable Object namespace, and the DII signer Worker is deployed. These facts establish deployed components and connectivity, not production identity conformance or zero-cost status.
> - Corrected DII/MTS host attribution from the first inventory pass: DII production is EC2 `i-0ecdbd413082e2c08` (`t3.small`, private `10.80.1.64`, VPC `vpc-07d8cf9f4f9a6ea1f`, `Environment=production`, `Workload=DII`, SSM Online). MTS is EC2 `i-04fdfcc376e4303a6` (private `10.81.14.71`, VPC `vpc-001e54d388e980760`, `Workload=MTS`, SSM Online). The older DII host reference `i-0886162025ac685f4` is no longer present. The DII Cloudflare VPC service resolves to `172.22.0.4:8788` through dedicated tunnel `metadusk-dii-production-vpc`; the MTS service resolves separately to `172.21.0.5:8080` through `metadusk-identity-vpc`. Both tunnels report healthy. The DII Worker has separate DII and MTS VPC-service bindings; preserve both and do not alter MTS.
> - The DII EC2 host is tagged `CostLimit=USD-5-monthly`; that tag is not billing evidence or approval to exceed the owner's exact-zero cost requirement. A running `t3.small` and attached storage are not proven free. Cost qualification remains blocked even though the production host/tunnel topology is present.
> - MAS/DII RFC 9421 Ed25519 request/response KMS keys and public SSM metadata exist. They are transport-signing keys for the authorization exchange, **not** a production MAS login/access-token issuer, JWT signing profile, JWKS service or MAS workload runtime. No MAS production runtime role was found in the current IAM role inventory.
> - AWS Cost Explorer for 2026-12-01 through 2026-12-22 is marked estimated and returns grouped service entries without a usable total. It shows EC2-Other charges offset by Data Transfer credits; therefore the observed net estimate is not evidence of sustained USD 0.00 infrastructure cost. Cloudflare billing/subscription usage remains unverified. AWS inventory was limited to `eu-north-1`; organization policy still blocks equivalent all-region inventory.
> - Do not repeat the already completed DII state-authority backup-evidence work (PR #341) or MAS/DII request-signing key provisioning. Current work should focus on exact-head CI, missing MAS token/runtime implementation, trusted tenant/subject evidence adapters, and resolving the production-vs-nonproduction host topology without activating paid infrastructure.
>
> ---
>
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

DII PR #285 ([test(dii): add durable registration repository contract suite](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/285)) adds a reusable test suite for actual DII registration repository adapters. It exercises atomic create, idempotent retry, changed-payload conflict, client-scope isolation, concurrent single-subject behavior and recovery through a fresh adapter instance. The included shared-map fixture validates only the contract harness; it is explicitly not durable storage and does not qualify any DII launch profile. PR #285 is draft and stacked on PR #284. Its production-image qualification workflow was still running at this status check; no passing result is claimed yet.

### MAS main CI failure diagnosed

The failed MAS main workflow on commit `725d158480575cc4d3db6f7421ad1d8775338da4` was not a behavioral test assertion. Node failed to import:

`packages/authentication/src/dynamodb-enrollment-intent-repository.mjs`

That module is imported by the runtime-composition file already present on MAS main, but the module itself is absent from main. The same incomplete composition also references the Cloudflare binding provider, which is present on the PR #13 branch but absent from main. The job reported 40 passing tests and one test-file import failure; the package's remaining suites passed.

This indicates a partial runtime-composition change on MAS main without its required adapter dependencies. PR #13 contains the missing candidate modules and related tests/configuration, but is a large, divergent draft branch. Do not merge it wholesale solely to repair this failure. The minimal safe repair must be reviewed as a separate change, preserving the $0 constraint and ensuring no provisioning/deployment occurs. The current DynamoDB adapter is only a code candidate; its actual free-tier eligibility, backup/restore, IAM, and runtime readiness are not established.

No MAS files were modified during this diagnosis. No workflow was rerun, no merge was performed, and no infrastructure or production service was changed.


### Exact-head qualification result for DII PR #285

The DII PR #285 head `fa5de099f5e793fadbd3f55b1b9045ba0f0050ef` completed its production-image qualification workflow successfully: locked dependency installation, the complete DII test suite, production Compose validation and image build/inspection all passed. The publish job was skipped. This confirms the new reusable contract suite does not break the DII repository build. The test still uses a shared-map test double and is not evidence of a real durable adapter or a qualified storage/authority profile.

### MAS composition repair PR

MAS PR #15 ([fix(mas): restore runtime composition with explicit adapter injection](https://github.com/Iamgetty/Metadusk-Authentication-System/pull/15)) is now open as a draft against MAS main. It removes imports of the missing DynamoDB/Cloudflare modules and aligns the factory with the actual main-branch `IdentityRegistrationService` constructor, requiring explicit DII registrar, MAS credential repository and audit sink ports. It does not select or provision infrastructure and does not create a process-memory fallback. Its GitHub Actions unit-test workflow was queued at the latest check; no passing result is claimed yet. PR #15 is unmerged and production remains unchanged.


## 2026-12-21 live Cloudflare cost-evidence check

- Cloudflare account API successfully returned the account's Worker script inventory. DII-related scripts present include `metadusk-dii-email-relay`, `metadusk-dii-signer`, `metadusk-dii-signer-canary`, `metadusk-dii-state-authority` and `metadusk-identity`; their usage model is reported as `standard`. This is inventory evidence, not proof of a free plan or zero usage cost.
- The D1 usage-insights endpoint returned an empty database list for the queried window. This does not prove that no D1 database exists or that no other Cloudflare product is billable.
- The DII signer and DII State Authority Worker inventory reports persistent invocation logs/traces enabled. Their current plan, ingestion/retention charges and account-level usage are not available from this connection; do not disable security telemetry as a cost shortcut.
- Cloudflare subscription and billing-history reads returned HTTP 403 because the connected API authorization lacks `billing:read`. Therefore Cloudflare plan/subscription status and actual billed spend remain **unknown**, not zero. Obtain owner-authorized read-only billing visibility before making any $0 claim.
- AWS account inventory/Cost Explorer remains unverified because the prior AWS read-only inventory attempt failed. Do not infer absent resources or zero charges.

This read-only check made no Cloudflare or AWS changes.


## 2026-12-21 DII–MAS registration source recheck

A fresh read of DII `main` confirms that the signed MAS registration adapter path exists and performs transport authentication, signed-request verification, credential-free JSON registration and signed response handling. However, the legacy public `POST /v1/identities` route remains active in the same HTTP server and passes its request body directly to `identityService.register()`. The current `IdentityService.register()` validates a password, hashes it inside DII and persists the resulting password hash through the identity repository.

This is a concrete unresolved violation of the target ownership boundary. Passing MAS PR #27 tests does not close it. Before first-party registration can qualify, DII must remove or permanently disable the legacy password-bearing route, retain only the authenticated MAS registration path for first-party enrollment, and add negative tests proving that DII never accepts, hashes, logs or persists password/verifier material. Existing external/federated identity flows must be checked separately and must not be broken by a blanket route removal. Until the route-level migration and tests are merged and qualified, first-party registration remains **NO-GO**.

This was a read-only source inspection. No route, code, runtime, secret, database, infrastructure or customer data was changed by the inspection.


## 2026-12-21 exact-head PR #317 requalification

The current PR #317 head was re-fetched as `6872e775b4c0c8cd735aef4d68d7b9d6c9ae290d`. All five recorded pull-request workflow runs for that exact head are completed successfully: DII signer Worker configuration validation, Verification Platform CI, GitHub-hosted staging runtime smoke, DII provider/VPC qualification, and DII production-image publisher workflow. The publisher workflow's successful conclusion is not evidence of publication or deployment; the PR remains draft and unmerged.

The PR description still cites an older head in its original verification section. A review comment requests refreshing that stale SHA and adding runtime-composition tests proving the actual first-party production profile passes both legacy-flow disable flags and refuses startup without the authenticated MAS registration runtime. It also requests a separate non-first-party/federated regression test. These are review follow-ups, not yet verified as implemented.

The current DII `main` source still contains the password-bearing `POST /v1/identities` handler. Therefore the main-branch exposure remains until PR #317 is approved, merged and production profile behavior is verified. No merge, deployment, publication, route change or infrastructure change was performed.
