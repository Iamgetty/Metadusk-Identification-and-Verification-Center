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

## 14. MAS-to-DII trusted-channel assessment — 2026-12-18

### Existing protocol decision retained

The current MAS `docs/DII-INTEGRATION-CONTRACT.md` already records the approved transport/integrity baseline: mutual TLS on every hop, RFC 9421 HTTP Message Signatures, RFC 9530 `Content-Digest` over the exact message content, and Ed25519 (`ed25519`) as the only initial HTTP Message Signature algorithm. Do not replace this with a Cloudflare Access service token, a bearer header, a shared HMAC, or a caller-supplied identity claim. The following still require explicit implementation decisions: service identity names, certificate trust roots/issuer and custody, mTLS certificate algorithm and TLS profile, freshness window, nonce/replay storage, proxy topology, rotation/revocation and independent review.

### Current runtime and Cloudflare evidence

- MAS main README states that MAS has no deployable authentication service, durable credential repository adapter, login flow, MFA, session management, token issuer, JWKS endpoint, public API or production infrastructure. `infrastructure/README.md` is currently a repository-layout note, not a deployed runtime definition.
- MAS main's integration factory uses injected ports; it does not supply a concrete DII HTTP registrar. MAS PR #15 is a branch-only composition correction and does not add a production service.
- DII PR #286 adds a credential-free route and injected service-channel port, but does not implement TLS peer verification, RFC 9421 verification, RFC 9530 digest verification, key/certificate custody or replay protection.
- The live Cloudflare account inventory currently lists two Access applications: the DII AWS workload-token endpoint and Persona Template Inspector. The only listed service token is named for the DII AWS email relay. There is no dedicated MAS-to-DII registration Access application or service token in this inventory. Do not reuse the existing email-relay token or the AWS workload-token application for MAS registration.
- The dedicated `metadusk-dii-production-vpc` tunnel is still inactive with zero connections. The shared `metadusk-identity-vpc` tunnel is healthy, but that does not establish that the dedicated DII origin is live or that the shared Worker is an approved MAS registration origin.
- Cloudflare Access service tokens are a possible additional edge gate, not the approved message-integrity protocol. Cloudflare's origin guidance requires validation of `Cf-Access-Jwt-Assertion` signature and claims (`iss`, `aud`, `exp`, `nbf`); merely checking for the header is insufficient. Cloudflare Tunnel's `Protect with Access` origin validation must be explicitly enabled where a tunnel is used; a tunnel alone does not validate Access JWTs.
- Cloudflare publicly advertises a $0 Zero Trust Free plan with a 50-user limit. This public pricing page does not establish this account's current entitlement, whether the exact service-token use is within its included limits, or that any associated infrastructure has zero marginal cost. Verify account billing/plan and applicable limits before selecting it. No paid upgrade is allowed under the current cost rule.

### Important DII PR #286 verifier-boundary gap

The current `POST /v1/mas/identities` route calls `authenticateRequest(requestContext)` before reading the request body. That context contains headers and the remote address, but not the exact raw body bytes. The adapter then passes the parsed request to the registration service. RFC 9421 verification must cover the exact request content via RFC 9530 `Content-Digest`; a verifier that never receives the raw body cannot establish that the signed content is the content being registered. Therefore PR #286 must not be described as implementing or verifying RFC 9421 signatures.

Before the route can be production-wired, split the boundary into two explicit phases:

1. **Transport preflight, before body read:** validate the authenticated TLS peer at the trusted TLS termination boundary and, if Access is enabled, validate the Access assertion's signature, issuer, exact application audience and time claims. Do not trust arbitrary forwarded-certificate headers from an internet-reachable client. The origin must not be reachable through an alternate unprotected path.
2. **Bounded raw-body verification:** read a strictly size-limited raw byte buffer; verify `Content-Digest` against those exact bytes; verify the RFC 9421 signature over the required method, target URI, digest and content-type components; pin Ed25519; bind `keyid` to the registered MAS service identity; enforce created/expiry bounds and a unique nonce; then parse the JSON and invoke the credential-free registration service. Zero the raw buffer on every exit path.

The adapter contract should expose distinct transport-preflight and signed-request-verification operations. The signed-request verifier must receive the raw body bytes and canonical request target; it must return a trusted caller object only after all checks pass. The route must never derive the trusted caller from JSON, a tenant header, an unverified JWT payload or an unverified certificate header.

### Replay, retry and durable-state requirements

- A valid signature is not replay protection. Enforce a bounded freshness window and durable nonce/replay detection scoped to the authenticated service identity. If no approved durable replay ledger exists, the production channel remains blocked.
- A MAS retry after an uncertain response should use a fresh signature nonce but the same tenant + client + registration request reference. DII's registration idempotency contract must return the original safe result for the same canonical request and reject a changed payload. Do not make the HTTP signature nonce the registration idempotency key.
- Certificate rotation must support an explicitly bounded overlap; revoked/expired/untrusted certificates and unknown `keyid` values fail closed. Define revocation propagation and incident rotation procedures before production.
- Request authentication must be complete before any identity repository mutation. Authentication, digest, signature, scope, schema, replay and repository failures must produce no partial registration.

### Proposed layered deployment shape (not configured)

MAS service runtime (not yet deployable) → dedicated Cloudflare Access application as an optional outer gate → dedicated DII origin path protected by mTLS → DII service-channel adapter verifies RFC 9421/9530 → credential-free DII registration service → an approved durable repository.

Access may reduce public exposure and authenticate the workload at the edge, but it is not a substitute for end-to-end mTLS and the signed request. The existing inactive tunnel is not usable evidence for this path. No existing shared Worker, shared tunnel, AWS email OIDC endpoint or email-relay token is to be repurposed.

### Next implementation sequence

1. Update DII PR #286's adapter contract and HTTP route to use two-phase transport preflight plus raw-body signature verification; add negative tests proving digest mismatch, altered body, invalid signature, wrong issuer/audience, expired/future timestamps, replayed nonce, unknown key ID, untrusted peer and bypass path all fail before repository access.
2. Add an independently reviewed RFC 9421/9530 verifier adapter, reusing the existing isolated verifier prototype only after checking its exact API and limitations. No hand-rolled JWT/signature parsing.
3. Define the certificate profile, issuer/trust roots, service identity, key custody, rotation/revocation, freshness and durable replay-ledger contracts jointly in MAS and DII. Do not generate keys or certificates as part of this design step.
4. Implement the MAS HTTP client only after MAS has a real deployable runtime and a qualified credential repository/audit sink. Its signature must cover the exact serialized bytes sent.
5. Qualify Cloudflare Access as an optional outer gate only after verifying current account plan/limits and confirming a dedicated origin/tunnel path. Do not create a service token or Access app before explicit approval.
6. Run cross-repository contract tests and independent security review; only then consider route/runtime wiring and a separately approved production cutover.

**Disposition:** trusted MAS-to-DII transport remains NOT IMPLEMENTED and NOT PRODUCTION-READY. The current PR #286 route is an injection boundary only and requires the two-phase raw-body verifier correction before it can be considered transport-ready.

No Cloudflare configuration, Access application, service token, tunnel, Worker, route, AWS resource, key, certificate, secret, production runtime, MAS or DII data was changed. No PR was merged or deployed.

## 15. DII MAS registration raw-body verification boundary — 2026-12-18

DII PR #286 has been extended from a single authentication hook to a two-phase injected service-channel contract:

1. `authenticateTransport(requestContext)` runs before the HTTP body is read. The request context includes method, request target, authority, headers, remote address and direct TLS socket peer metadata when the Node server itself terminates TLS. A plain HTTP origin behind a proxy does not gain a verified client certificate from this metadata; a separately authenticated proxy assertion or end-to-end TLS arrangement must be qualified.
2. `verifySignedRequest({ requestContext, rawBody })` receives the exact bounded raw request bytes before JSON parsing and must return the trusted caller only after verifying the RFC 9530 digest, RFC 9421 signature, canonical request target, registered Ed25519 key/service identity, freshness and durable replay controls.
3. Only after verification does the route parse the JSON and call the credential-free registration service. The raw byte buffer is cleared in a `finally` path.

Tests now cover required two-phase ports, transport preflight failure, exact raw-buffer handoff, altered-body rejection before repository access, credential-field rejection and the unconfigured 503 response.

**Important:** this does not add a cryptographic implementation. The test verifier is a test double, not cryptographic evidence. DII PR #286 exact head `add9fd913d986cdab7bea62c6b7ea4026f155d85` passed workflow `50281251662` (run 672): full DII test suite, production Compose validation, and production image build/inspection succeeded; publish was skipped. The preceding run 671 also passed all qualification stages. Earlier run 668 failed due duplicate helper declarations, which were removed before the passing runs. Keep the PR unmerged and the production route unconfigured until exact-head CI, an independently reviewed verifier, durable replay storage, a qualified repository and runtime, and the six launch profiles are complete.

No production route, Worker, tunnel, Access app, token, key, certificate, AWS resource or data was changed.

## 16. RFC 9421 verifier-library integration findings — 2026-12-18

The DII architecture decision and merged MAS PR #10 select `@misskey-dev/node-http-message-signatures@1.1.3` for isolated interoperability testing only. The upstream maintenance fork now has tag `v1.1.3` at commit `3f0e2355c2dd224fa003d42a144d3e055c62d035`, and its source package metadata declares version 1.1.3. Its release notes still describe npm staging as an owner-controlled, single-attempt process and say the package was not publicly published at the 2026-11-15 preflight. Public registry availability/staging status has not been independently confirmed in this work. Therefore DII has **not** added this package as a dependency or generated a lockfile entry. Do not substitute 1.1.2 or install an unverified Git dependency just to proceed.

### Source/API findings for the approved prototype

The upstream source exports the distinct RFC-only APIs:
- `parseRFC9421RequestOrResponse`
- `verifyRFC9421Signature`
- `verifyRFC9530DigestHeader`

The prototype must call these direct APIs, not the generic draft/RFC dispatcher and never the legacy draft parser/verifier. It must pin `alg="ed25519"` itself and pass `algorithms: ["ed25519"]` to signature verification; the library's default verifier allowlist includes several other algorithms.

The digest helper must receive the exact raw body buffer and explicit `algorithms: ["sha-256"]`, with `failOnNoDigest: true` and `verifyAll: true`. Additional strict wrapper checks remain mandatory:
- Inspect Node `rawHeaders` and reject duplicate security-sensitive fields before library parsing. The current source's flat-header collector keeps the first occurrence and drops later occurrences, so it must not be relied on to detect duplicate `Signature`, `Signature-Input`, `Content-Digest`, `Host` or `Content-Type` fields.
- Parse the Structured Field `Content-Digest` dictionary strictly and require exactly the single approved `sha-256` member. The helper can ignore unsupported digest algorithms when another accepted digest matches; the wrapper must reject mixed/unsupported digest dictionaries.
- Require one signature label and matching Signature/Signature-Input entries; explicitly require `alg`, `keyid`, `created`, `expires` and `nonce`. The RFC parser validates provided parameter types/freshness but does not require all profile parameters to be present.
- Enforce the approved required components (method, authority, target/path, content type and content digest), configured expected authority and exact route target; never reconstruct authority from untrusted forwarded headers.
- Resolve the key only from an injected service-scoped trust registry; a request's `keyid` is a selector, not proof of identity.
- Keep mTLS peer validation separate. Verify response signatures and RFC 9421 related-request binding in the MAS client before treating a registration result as trusted.

### Implementation disposition

The next prototype must be isolated and dependency-pinned, use a trusted key resolver and injected clock/freshness policy, and include the complete negative/interoperability suite from the architecture decision. It must not invent numerical freshness values, a replay cache, a new state authority, a PKI issuer, or a key store. Until the approved package artifact and dependency tree are verified and the replay/idempotency authority is selected, the injected verifier remains unimplemented and the DII route remains unconfigured.

No npm package, DII dependency, lockfile, key, certificate, secret, endpoint, AWS/Cloudflare resource, or production setting was changed by this assessment.

## 17. Duplicate security-header rejection — 2026-12-18

DII PR #286 now preserves Node's original `rawHeaders` sequence in an immutable array, in addition to normalized headers. This is required because normalized Node header values can hide duplicate field-line boundaries.

A new pre-verification policy rejects duplicate instances of security-sensitive fields: `Host`, `Content-Type`, `Content-Digest`, `Signature`, `Signature-Input`, `Content-Length`, `Transfer-Encoding`, `Authorization`, and forwarding headers. It also rejects Content-Length/Transfer-Encoding ambiguity and malformed raw-header pair structures. The policy runs after transport preflight but before request-body consumption and before the signature verifier. Rejected request bodies are drained without being parsed or passed to registration.

A focused unit suite covers case-insensitive duplicate security fields, malformed pairs, non-sensitive repeated extension headers and Content-Length/Transfer-Encoding framing ambiguity. The route passes the immutable raw header sequence to the future verifier so strict field cardinality can be enforced there.

DII PR #286 exact head `536d7626a074bcaa1f8e49a1a14b7ad6f03b7dd6` passed workflow `50282507234` (run 680): complete DII test suite, production Compose validation and production image build/inspection all succeeded; publish was skipped. The route-level duplicate-header fixture was removed after Node's parser returned 400 before the route-level assertion; strict duplicate handling remains covered by focused policy unit tests. This policy is an additional parser-safety control, not a substitute for strict RFC 9421 Structured Fields and RFC 9530 digest validation. Production route remains unconfigured. No production routes, resources, credentials, certificates or data changed.


## 18. Shared MAS–DII HTTP signing profile — implementation contract gate

### Baseline decisions already recorded

The MAS integration contract on MAS `main` records the owner-approved transport/integrity baseline:

- TLS with authenticated mutual-TLS service identity on every hop.
- RFC 9421 HTTP Message Signatures.
- RFC 9530 `Content-Digest` calculated over the exact HTTP message content.
- Ed25519 (`ed25519`) as the sole initial RFC 9421 signature algorithm; implementations must pin it and reject algorithm negotiation, fallback and downgrade.
- The DII registration semantic/idempotency frame is the shared v0.2 canonicalization contract in PR #284. Its `tenantId`, `clientId` and `registrationRequestRef` fields are not substitutes for transport freshness or signature replay protection.

These decisions do not yet constitute a complete wire profile. This section records the exact gaps that must be resolved jointly before either repository implements a cryptographic adapter.

### Wire-profile decisions still required

| Area | Current disposition | Required closure |
|---|---|---|
| Signature label/cardinality | Not frozen | Require exactly one approved signature label and exactly one matching Signature-Input/Signature entry; specify duplicate/unknown label behavior. |
| Covered components | Not frozen | Jointly approve the exact RFC 9421 component identifiers and ordering for request and response messages. At minimum, bind method, canonical target/authority, content type and Content-Digest; confirm whether additional components are required. |
| Canonical target and authority | Not frozen | Define origin-form versus absolute-form handling, default ports, path/query treatment, host/authority normalization, and the configured expected authority. Never trust arbitrary forwarded host/proto/certificate headers. |
| Signature parameters | Required in principle, profile incomplete | Require and validate `alg`, `keyid`, `created`, `expires` and `nonce`; define parameter syntax, bounds and unknown-parameter behavior. |
| Digest profile | Not frozen | Require one `Content-Digest` dictionary member only: `sha-256`; reject absent, malformed, duplicate, mixed-algorithm or additional digest members. Verify against exact raw bytes before JSON parsing. |
| Key/service identity | Not frozen | Define stable MAS service identity names, key-id namespace, trusted key registry, key status and binding between the verified key, mTLS peer and allowed operation. A key ID is a lookup selector, not proof of identity. |
| Freshness | Not frozen | Owners must select maximum message age, permitted clock skew and expiry constraints. Do not invent numeric values in code or fixtures. |
| Replay | Not frozen | Select an approved durable nonce ledger, uniqueness scope, atomic consume semantics, retention and outage behavior. In-memory or process-local replay caches do not qualify. |
| Registration retry | Semantic rule exists | A retry after uncertain response uses a new signature nonce but the same v0.2 tenant + client + registration request reference and identical canonical registration payload. The signature nonce must never be the registration idempotency key. |
| Response integrity | Not frozen | Define whether and how DII responses are signed, which response components are covered, how the response is bound to the initiating request, and how MAS validates status/body before trusting it. |
| Error semantics | Partially defined | Freeze authentication, digest, signature, replay, key, scope, schema, repository and transient error mapping without leaking identity or key-existence information. |
| Proxy/TLS topology | Not qualified | Identify the actual TLS termination boundary and prove authenticated peer identity survives every hop. Do not accept client-supplied forwarded-certificate headers. |
| Rotation/revocation | Not frozen | Define trust-root ownership, certificate and signing-key algorithms/profiles, overlap, revocation propagation, emergency rotation and audit evidence. |

### Cross-repository conformance fixtures

The first shared fixture set must be test-only and contain no production keys or secrets. It should cover:

1. A deterministic valid request with exact method, target, authority, content type, raw body bytes, SHA-256 digest, Signature-Input parameters and expected covered-component base.
2. A valid registration payload matching the DII v0.2 canonicalization vector, demonstrating that transport nonce and `registrationRequestRef` are independent.
3. Mutated body and digest mismatch.
4. Missing, duplicate, malformed, mixed-algorithm and unsupported digest fields.
5. Missing/duplicate signature labels, invalid signature, algorithm downgrade and altered covered component.
6. Unknown, revoked, expired and wrong-service key identity; mTLS peer mismatch and untrusted peer.
7. Missing, stale, future-dated, expired and replayed signature parameters/nonces.
8. Wrong authority, target, method, content type, tenant or client scope.
9. Fresh-nonce retry with identical registration reference/payload; changed-payload conflict.
10. Invalid or unbound response signature and response/request correlation failure.

Each repository must consume the same versioned fixture bytes (or a mechanically verified identical copy) and prove positive and negative parity. A passing mock-only test is not cryptographic conformance.

### Current implementation disposition

- DII PR #286 is still an injected two-phase boundary. Its raw-header capture and duplicate-security-header policy are parser-safety controls; no RFC 9421 or RFC 9530 verifier is implemented.
- MAS PR #13 and PR #15 remain draft/unmerged. MAS main still has no deployable authentication runtime or concrete DII HTTP registrar/client. PR #15 corrects dependency injection only.
- The previously selected RFC 9421 library artifact/publication status remains unverified; no dependency or lockfile entry is approved until the exact package artifact, integrity and API are verified.
- No numeric freshness window, nonce authority, service identity, certificate profile, key custody or proxy trust model is selected. Do not generate keys/certificates or wire a verifier until those decisions are approved.
- PR #282 itself is draft and currently reports a stale/non-mergeable base. This document update does not resolve its base-branch condition.

**Gate:** shared transport remains NOT IMPLEMENTED and NOT PRODUCTION-READY. The next coding step is blocked on joint approval of the unresolved profile rows above, followed by test-only cross-repository fixtures and independent cryptographic review. No production route, Cloudflare/AWS resource, secret, key, certificate, data or deployment was changed.


### Conformance-vector implementation progress

The existing shared v0.2 baseline fixture is now extended identically in both repositories (the fixture blobs have the same Git blob SHA). DII PR #284 and MAS PR #13 consume the same added vectors:

- Accepted: email/display-name edge trimming and lowercase email normalization.
- Accepted: preservation of internal display-name whitespace.
- Rejected: C0 and DEL controls, malformed UTF-16, invalid email shape, empty display name and extra credential fields.
- Rejected: leading-whitespace tenant and empty client identifier.
- Both implementations must emit the same exact canonical frame bytes for each accepted vector and reject each negative vector.

The vectors are deterministic semantic-normalization conformance tests only. They do not define or imply an HTTP signature component set, timestamp window, nonce policy, key identity, certificate profile or cryptographic interoperability. No transport-profile assumptions were added.

DII PR #284 head `6c1c9da82a2caedaccc7f9ab3b41f9c1bc9d1d27` and MAS PR #13 head `37dfb8e3198c229f2a058bf87254e067d97b5769` have new CI runs queued/in progress; do not report these new test additions as passed until both exact-head runs complete successfully.


### Exact-head CI follow-up

DII PR #284 production-image qualification run 681 completed successfully on the updated head: full DII test suite, production Compose validation and image build/inspection passed; publish was skipped. The DII signer Worker configuration validation, provider/VPC qualification and isolated GitHub-hosted staging runtime smoke also completed successfully. These are validation-only workflows; no Worker deployment or production infrastructure change was performed.

The first MAS run 504 exposed a test assertion conflict: the existing fixture safety check prohibited the literal word `password`, while the newly added negative vector intentionally includes a password field to prove that credential-bearing identity attributes are rejected. The MAS test was corrected so the explicit rejection vector is excluded from the no-credential-material scan and separately asserted to contain only the synthetic forbidden-field test value. No production code changed. MAS run 506 is now validating the correction; report its outcome only after completion. DII Verification Platform CI run 7304 is also still running.


### Conformance-vector CI result

The shared v0.2 conformance additions now pass on both exact heads:

- DII PR #284: `6c1c9da82a2caedaccc7f9ab3b41f9c1bc9d1d27`; production image workflow run 681 passed, and Verification Platform CI run 7304 passed. Provider/VPC qualification, signer Worker validation and isolated staging smoke also passed.
- MAS PR #13: `9bb886985c8068ab14b96bb54a53b363145fe471`; MAS core verification run 506 passed. The preceding run 504 correctly exposed the fixture guard/test-vector contradiction; the guard was narrowed and the explicit synthetic credential-field rejection case retained.

Both repositories now prove identical v0.2 canonical bytes for the accepted vectors and reject the shared negative vectors. This is semantic registration-frame conformance only, not HTTP-signature or cryptographic-channel qualification.
