> **Superseded for current first-party DII launch (2026-12-27):** this roadmap contains earlier profile and credential-ownership decisions. The current first-party standalone architecture is governed by [ADR — first-party standalone through DII State Authority](../architecture/ADR-DII-FIRST-PARTY-STATE-AUTHORITY.md) and the [canonical DII launch path](../launch/DII-CANONICAL-LAUNCH-PATH.md). Retain the historical batch/evidence records below; do not use conflicting legacy first-party PostgreSQL or DII-local authentication instructions.

> **AUTHORITATIVE OWNER RECONCILIATION — 2026-12-22.** Current DII launch scope is eight profiles: four storage/state arrangements (standalone, customer-owned database, MIS, and optional DII State Authority) crossed with two identity-authority models (first-party and delegated). The DII State Authority is an optional arrangement, not a universal dependency or hidden fallback. This matrix supersedes historical six-profile references where they conflict. No profile is qualified by this statement.
>
> **Launch cost policy — supersedes earlier cost-gate language:** cost and billing verification are a post-launch review item, not a DII launch blocker. Do not delay an otherwise qualified launch solely because the USD 0.00 target has not been independently established. Record actual spend, allocation, unit economics, cost controls and optimization actions in the post-launch review. This policy does not authorize new infrastructure, paid upgrades or unapproved spend.
>
> **Qualification rule:** each of the eight profiles must independently pass all 18 required capabilities using its real storage and identity-authority providers, with verifiable evidence provenance. CI, mocks, source presence, synthetic fixtures, configuration flags, and documentation do not establish production qualification. Unqualified profiles remain unavailable.
>
> **Post-launch cost review:** independently reconcile AWS and Cloudflare billing/usage across relevant accounts, regions, services, requests, storage, data transfer, backups and overages. If billing evidence is unavailable, record cost as UNKNOWN, not USD 0.00. Do not infer zero cost from free-tier labels or inaccessible billing data. This review is scheduled after launch and is not a release gate.
>
> **Production boundary:** this reconciliation authorizes repository-only work and read-only evidence gathering. It does not authorize deployment, image publication, resource provisioning/resizing, route or traffic changes, secret/key creation, migrations, or production identity processing. Keep MTS independent and unchanged.

---

# Finalization and launch roadmap

## Governing owner-approved architecture — 2026-12-14

**Read this section as authoritative over older batch notes and historical implementation records below.** Identity authority and customer storage selection are separate dimensions. DII itself remains **zero-database** and does not own, provision, bundle or require a DII-owned database.

DII is itself a full IAM and identity-provider platform. Its first-party authority provides DII-native identity lifecycle, authentication, MFA/recovery, sessions/revocation, authorization, OAuth 2.0 / OpenID Connect provider services, token issuance/validation, JWKS, application registration, SSO and federation. It does not require Google, Microsoft Entra ID, Okta, Auth0 or another external IdP.

The two identity-authority models are: delegated identity (the customer retains authority through its own application/database integration or an identity system it already operates) and first-party identity (DII itself is the identity authority). External IdP connections are optional federation/social-login/enterprise-SSO integrations only when a customer explicitly requests them. They are not a prerequisite for DII or first-party DII. These authority models are independent of the three customer storage choices:

1. **DII standalone — no database connected:** no customer database and no MIS. This is a first-class full-identification product choice, not a trial or reduced capability tier.
2. **DII + customer-owned database:** the customer connects and controls its own database; DII supplies versioned adapters and read-only schema/checksum verification. Customer migrations are customer-applied.
3. **DII + Metadusk MIS:** optional separate Metadusk storage facility. MIS is not mandatory for Choices 1 or 2, but a production-qualified MIS integration is a required selectable option in the DII launch release.

**Owner clarification — 2026-12-16:** Customer-owned storage and MIS are both optional to each customer, and both must be included, supported and qualified at launch. “Optional” means a customer can choose standalone or the other storage mode without either dependency; it does not mean the integration may be deferred until after launch. The three storage modes must be presented as launch choices, while each remains blocked from production selection until its own implementation and qualification gates pass. The current MIS adapter is incomplete and MIS is not production-qualified; this is an outstanding launch gate, not an approved post-launch feature. Storage mode remains independent of first-party versus delegated identity authority.

**Mandatory parity rule:** all three choices must support the same identification/verification quality and core functional capabilities: registration/proofing, authentication, MFA/recovery, identity lifecycle, sessions/revocation, OAuth/OIDC provider and client capabilities as applicable to the authority model, audit/history, tenant isolation, abuse controls and signing. The currently incomplete standalone runtime's disabled token issuance/JWKS is an implementation gap, not an approved product limitation; complete and test it before calling standalone launch-ready. Storage selection changes state ownership, durability and recovery responsibilities—not identification assurance, verification policy or product capability. Every mode must pass the same synthetic conformance suite before production qualification.

Choice 1 must not silently substitute process memory, a hidden database, KV/object storage, cache or an unapproved external store for durable state. Its no-database design must explicitly qualify customer-delegated authority where used and/or portable user-held credentials/authenticators with DII signing and verification. Credential status/revocation, session expiry, recovery, account lifecycle and audit evidence must have documented safe semantics. A memory-backed preview is not proof of full parity. No mode may claim durable history without a durable authority.

**TradeMate is explicitly Choice 2:** DII integrates with TradeMate-owned PostgreSQL; TradeMate retains database ownership and customer account lifecycle. TradeMate does not use Choice 1 or MIS. DII must not create shadow Metadusk accounts or take over TradeMate password, MFA, recovery or deletion authority.

**Current release state (last verified 2026-12-14):** PR #229 is merged. The dedicated DII EC2 host exists, but the production ECR repository was empty and the dedicated DII tunnel inactive. TradeMate's restricted-role TLS/schema/checksum/RLS qualification remains outstanding. MIS adapter qualification remains outstanding. The first-party PostgreSQL/RDS work described in older sections is historical implementation context, not an authorization or requirement for DII to own a database; first-party identity must be reconciled with the zero-database and customer-selected storage contract. The documentation-only storage-parity work is tracked in [issue #238](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/issues/238). The prior Verification Platform CI run `49350005774` was triggered on an earlier documentation head (`8d3ef89511d5f0f59ebb33aee891c7e6bc0a5545`); several jobs were cancelled, so it is not a green exact-head result. No full CI pass has been established for the latest documentation head. Run and inspect the complete workflow against the next implementation candidate before claiming CI green.

**Launch-mode inclusion gate:** standalone zero-DII-storage, customer-owned storage, and MIS-backed storage are all in launch scope. Customer-owned storage and MIS are independently optional. Neither may be described as a future/post-launch option; neither may be enabled before its real adapter/provider passes the shared conformance, security, recovery and operational qualification gates. This requirement does not authorize DII-owned persistence or make MIS a dependency of standalone/customer-owned deployments.

**Do not declare DII launched or process live identities until** the relevant selected storage mode and authority profile pass parity and security gates, the gated production artifact is published/deployed, the dedicated DII origin/tunnel is healthy, and end-to-end synthetic checks pass. Do not touch the MTS VPC, MTS Worker binding or MTS VPC Service. Do not retire the old shared VPC while TradeMate's RDS peering or MTS still depends on it.

---


**Status: active close-out plan — production is not yet approved.**  
**Scope:** finish and launch the existing Metadusk Identity product. This roadmap replaces feature expansion as the immediate development priority; it does not authorize a merge, deployment, provider activation or production route activation.

## 2026-12-13 — standalone production profile and MIS contract

- Added the explicit `standalone` production runtime profile with a release-gated preflight, bundled bounded process-local rate limiter, single-instance guard and explicit non-durability acknowledgement. OAuth/OIDC token issuance, JWKS publication and federation are disabled without durable protocol state; no signing service is required in this mode.
- Added `apps/identity-core/deploy/identity-standalone-production.env.example` and `apps/identity-core/deploy/DII-STANDALONE-INSTALLATION.md`. Standalone data (identities, sessions, registrations, organisation records, OAuth state and revocations) is volatile and cleared on process restart. It must not be used for workloads requiring durable records, cross-instance consistency or HA.
- Added `docs/integration/DII-MIS-PERSISTENCE-INTEGRATION-CONTRACT.md` defining the future MIS adapter contract and qualification requirements. MIS remains under development and is not wired into DII.
- Identity Core full test suite, self-hosted container/Compose validation, SDK/CLI tests, secret/SBOM checks, staging runtime smoke, provider/VPC qualification, signer Worker validation, production provider configuration validation and image publisher qualification all passed at code commit `20cc9a5c953f94e74529ab022aaa9a72a78556d9`. The image publisher qualified but skipped publishing, as expected without release authorization.
- PR #229 remains open and unmerged. The latest branch is based on main with 0 commits behind; it is 274 commits ahead. The latest branch head `5dbe81814d73e814edf425994088b0aff167fd8c` has all six required workflows completed successfully.
- This CI evidence does not authorize merge, image publication, production deployment, IAM policy application, tunnel activation or VPC route cutover. Keep all production changes behind the explicit release gate.

## 2026-12-13 — customer deployment modes and bundled database adapters

- Owner-confirmed customer choices are: (1) standalone DII with no database, (2) DII with the customer's own database using DII-bundled drivers/adapters/schema and installation tooling, and (3) DII backed by Metadusk MIS after MIS is developed and separately qualified.
- Added `docs/installation/DII-INSTALLATION-MODES.md` and `apps/identity-core/deploy/identity-customer-postgres.env.example`.
- Production preflight, the Secrets Manager configuration installer and provider qualification now accept the bundled PostgreSQL metadata adapter and PostgreSQL account-security rate limiter. Customers do not need to build separate metadata HTTP or rate-limiter services when selecting the PostgreSQL mode.
- Customer SQL remains customer-controlled; DII does not apply customer DDL or migrations automatically. Database URLs and credentials are validated, including rejection of placeholders.
- Exact-head verification for `e499f808879d5593c70e511398a6dfa12e4b9739`: all six required workflows passed, including Identity Core tests, production configuration validation, staging runtime smoke, provider/VPC qualification, image qualification and signer Worker validation. This is CI evidence only.
- MIS remains under development. No MIS endpoint, secret, dependency or production resource has been introduced into DII.

## 2026-12-13 — current production-readiness correction

- DII has three intended customer-selectable modes: standalone database-free, customer-owned database using DII-bundled adapters/install tooling, and Metadusk MIS-backed persistence once MIS is released and qualified. MIS is under development and is not a DII launch dependency. Persona sandbox integration is complete; Smile ID is out of scope; TradeMate onboarding is post-launch.
- Provider integration and qualification are complete by owner confirmation. Gate 2 is closed; do not repeat provider qualification or synthetic conformance without concrete regression evidence.
- Dedicated DII signer Worker provisioning is complete. DII email uses Resend through the Cloudflare relay; no SES dependency.
- PR #229 is open, unmerged and GitHub reports it mergeable. Its feature branch is based on current main (0 commits behind; 286 commits ahead in the current compare result). Current head before the standalone additions: `e499f808879d5593c70e511398a6dfa12e4b9739`; see the newer standalone section above for the latest verified code commit.
- Exact-head GitHub Actions: 6/6 workflows completed successfully at `5dbe81814d73e814edf425994088b0aff167fd8c` (Verification platform CI, DII provider/VPC qualification, signer Worker configuration validation, production image publisher qualification, production provider configuration validation, and GitHub-hosted staging runtime smoke). This is CI evidence only; it is not production deployment or independent release approval.
- Current release gate remains closed: no production image has been published to the DII ECR repository; the real customer provider-config secret is absent; DII runtime and dedicated tunnel are not active; and the runtime secret-read IAM policy and DII-only VPC route cutover remain unapplied/unverified.
- The live production host, DII ECR, Secrets Manager, tunnel and Cloudflare routing observations are recorded in [Production Readiness Recheck — 2026-12-13](../release/PRODUCTION-READINESS-RECHECK-2026-12-13.md). Do not reuse earlier snapshots where superseded.
- Do not mutate AWS/Cloudflare production, merge PR #229, publish or deploy an image, activate a route/provider, or process live identity data without the required explicit authorization.
- Keep MTS infrastructure untouched and verification execution disabled. Both delegated identity and first-party Metadusk identity authority are required launch tracks. DII's persistence modes remain standalone non-durable and customer-owned database; MIS is future-only until separately qualified.
- No new staging environment is required or authorized. Use only the already-approved host/runtime and existing shared gateway/tunnel topology; preserve the shared hostname, Worker and MTS binding.

## 2026-12-12 — historical launch-scope correction

The December 12 evidence register is retained as a historical snapshot. Where its deployment, email-relay or AWS-access statements conflict with the December 13 recheck above, use the newer recheck.

## Product and architecture baseline

Metadusk Identity is a headless Digital Identity Infrastructure (DII) service with three customer-selectable operating modes: (1) standalone database-free DII; (2) DII connected to an optional customer-owned database using adapters, drivers, installation/configuration tooling and migration/validation assets supplied in the DII installation package; and (3) DII backed by Metadusk MIS after MIS is released and its integration is qualified. Customers must not be required to build metadata APIs, rate-limiter services or other supporting infrastructure to install DII. External providers remain optional integrations, not universal prerequisites. The database-free mode must remain usable without database configuration; stateful capabilities must fail safely when no supported authority is selected. MIS is under development and is not a DII launch dependency.

- **First-party DII authority launch profile:** First-party authority is a required launch capability alongside delegated identity. It owns Metadusk identity registration, account lifecycle, password authentication, email verification, MFA/recovery, sessions, OAuth/OIDC and revocation. The dedicated release-gated `first-party-production` startup/preflight profile is now implemented on PR #229, with a customer-owned PostgreSQL environment template and installation/migration guide. It enforces customer-applied migrations, read-only checksum verification, least-privilege runtime role checks, managed AWS KMS signing, PostgreSQL-backed distributed rate limiting, protected MFA key material and health-checked Cloudflare email delivery.
- **PostgreSQL concurrency and runtime-role qualification added:** the PostgreSQL 16 CI integration suite runs two independent account-security service instances against the same database. It verifies TOTP counter replay prevention, concurrent recovery-code single-use, exactly-one-winner password-reset redemption, peer-visible session invalidation, and concurrent refresh-token rotation where replay revokes the complete family and its issued access token. A separate real-PostgreSQL test creates a restricted non-owner runtime role, verifies the production role guard accepts it, exercises durable identity/session operations, and confirms it cannot create or alter schema objects. Both first-party production preflight and the PostgreSQL pool itself reject connection-string SSL options that could override DII-managed certificate verification. At candidate head `2d7e7d987e3118b151b1ae0a5592a88e7b6777b5`, identity-core CI passed **622/622 tests** and the dedicated first-party PostgreSQL integration passed **617 tests, 0 failures** (five tests skipped by that workflow's narrower test environment).
- **Managed signing qualification added:** the KMS Ed25519 adapter now has CI coverage for tagged tenant/namespace enforcement, Ed25519 signature verification through the managed signer wrapper, AWS KMS key ARN identifiers, pre-provisioned key rotation, retained old-key verification, and rejection of invalid active/next-key sets. The production installation guide documents the required KMS tags, least-privilege IAM actions and controlled rotation sequence.
- **Remaining first-party production qualification:** added `npm run qualify:first-party-production` and `apps/identity-core/deploy/FIRST-PARTY-PRODUCTION-QUALIFICATION.md`. The live, read-only harness now checks customer PostgreSQL TLS/CA/hostname connection, minimum server version, least-privilege runtime role, migration ledger/checksums and tenant-scoped RLS; it exercises actual AWS KMS Describe/GetPublicKey/ListTags/Sign operations using temporary workload credentials; and validates Cloudflare Access workload OIDC plus authenticated email-relay provider health without sending email. This harness is implemented but has not been run against customer-owned endpoints or production provider credentials. Still outstanding: live evidence from the customer database, actual AWS role/key policies and Cloudflare relay; isolated backup/restore and revocation-reconciliation exercise; independent security/privacy review and customer acceptance. Do not describe mocked CI as external provider qualification.
- **Customer-owned database mode:** when selected, DII's installation package supplies the supported database drivers, adapters, setup/configuration tooling, migration bundle, validation and conformance tooling. The customer owns and administers the database and controls schema application, credentials, backups, retention and availability. DII must not require the customer to build a separate metadata API or rate-limiter service. Customer OIDC and other external identity providers remain optional integrations where the customer chooses delegated identity authority.
- The first-party and delegated profiles are distinct deployment choices. Their environment templates, runtime guards, provider modules, data-flow records and release evidence must identify the selected profile.
- The broader DII architecture must continue to support database-free delegated operation; optional customer-database integration remains customer-controlled. No universal Metadusk-owned DII database is authorized by this roadmap.
- Customer-selected KMS/HSM or approved remote signing systems own private Ed25519 signing keys; private keys must not enter the Identity process.
- A shared/distributed rate limiter or approved edge control is required for production.
- Do not introduce an unreviewed schema, credential store or TradeMate-specific infrastructure. Deliver both delegated and first-party authority launch tracks under the same DII platform, with separate runtime profiles and evidence gates.
- The Cloudflare Worker is an edge gateway, not the Identity backend. Keep it fail-closed until a real, approved backend is qualified and connected.
- The MTS verification route is a separate activation decision. Launching DII does not automatically authorize document/biometric verification or external evidence processing.

The binding rules are in [DII and MTS Database Ownership and Operating Modes](../architecture/DII-MTS-DATABASE-OWNERSHIP-AND-OPERATING-MODES.md).

## What is already present in the release candidate

The repository already contains the Identity Core and protocol implementation, TypeScript SDK, CLI, provider contracts and validators, provider-conformance runners, self-hosted systemd/container deployment references, health/readiness checks, CI/security/SBOM workflows, and controlled-release, operations, privacy and smoke-test procedures.

These are implementation assets, not proof that real customer integrations, deployed infrastructure, independent assessment or legal approvals have passed.

## Remaining launch gates

Only the following work should receive roadmap priority until launch.

### Gate 1 — Freeze and accept the release candidate

- [ ] Reconcile the release PR stack and confirm every required change is represented in one reviewed candidate.
- [ ] Confirm the candidate is based on the intended main history and has no conflicting first-party database/authentication changes.
- [ ] Review the complete diff, licensing, security boundaries and documentation.
- [ ] Obtain a fresh independent approval against the exact current head; resolve all review threads.
- [ ] Run all required CI, security, dependency, secret-scanning, container and SBOM/provenance checks against that exact head.
- [ ] Record the final main SHA, immutable artifact digest, SBOM and workflow evidence.

**Exit evidence:** reviewed, integrated candidate; current independent approval; all required exact-head checks green; no unresolved merge conflicts or release-blocking findings.

### Gate 2 — Provider integration and qualification (closed)

**Closed by project-owner confirmation:** provider integration, provider conformance and the associated qualification work have already been completed. Do not repeat this work or treat synthetic conformance as a new launch blocker. Preserve the existing evidence and reopen this gate only if a concrete production-readiness test demonstrates a regression or missing acceptance artifact.

**Exit status:** completed per the existing project record and owner confirmation. The remaining work is production deployment readiness, end-to-end origin/routing verification, release review and the applicable security/privacy/operational release acceptance.

### Gate 3 — Qualify the actual deployment

- [ ] Select and document the initial DII/MTS launch topology and accountable infrastructure owner. TradeMate onboarding and its customer-specific PostgreSQL, network, credentials, domains and infrastructure are post-launch work and are not prerequisites for initial DII/MTS launch.
- [ ] Prepare a dedicated isolated backend with approved host/container, IAM, secrets, network ingress/egress, TLS, origin restrictions and patching controls.
- [ ] Verify the shared non-production backend deployment and its Cloudflare connection. Confirm DII and MTS route isolation, authenticated forwarding, readiness and origin restrictions; do not split the services into separate infrastructure merely to satisfy an obsolete hostname assumption.
- [ ] Verify Cloudflare WAF/DDoS/rate controls and origin protection for the actual zone and plan.
- [ ] Verify liveness and readiness separately; readiness must fail if any required provider is unhealthy.
- [ ] Inspect actual logs, traces, metrics, crash handling, swap, backups and support tooling for prohibited credentials, tokens, identity claims or customer evidence.
- [ ] Complete load, restart, graceful shutdown, dependency outage and rollback tests only in an already-approved non-production environment. Do not create a new staging environment; if no approved target exists, record the tests as outstanding rather than touching production.

**Exit evidence:** deployed non-production topology, exact configuration revision, restricted origin, successful dependency readiness, no-persistence inspection and operational test report.

### Gate 4 — Independent security and privacy/legal acceptance

- [ ] Engage an independent assessor and sign scope, independence/conflict declaration, rules of engagement and exact candidate SHA/artifact scope.
- [ ] Complete independent application, protocol, tenant-isolation, cryptography, supply-chain, infrastructure and deployment security testing.
- [ ] Complete dynamic testing/penetration testing only against an already-approved non-production target with synthetic identities and written rules of engagement. Do not create a new staging environment or run active tests against production under this roadmap.
- [ ] Close all Critical and High findings; formally record authorized acceptance, mitigation and expiry for any residual Moderate findings.
- [ ] Complete the data-flow/retention register and jurisdiction-by-jurisdiction controller/processor, lawful-basis, DPIA/TIA and international-transfer review as applicable.
- [ ] Execute required customer/provider agreements, DPAs and subprocessor approvals; confirm retention, deletion, breach notification and support-access terms.
- [ ] Obtain written security and privacy/legal acceptance for the exact service scope, customer, provider and jurisdiction.

**Exit evidence:** signed independent report and retests; no unresolved Critical/High findings; completed legal/privacy records and executed required agreements. Templates or internal tests do not satisfy this gate.

### Gate 5 — Operational acceptance

- [ ] Name service owner, deputy, infrastructure owner, security contact, privacy/legal contact and customer/provider escalation owners.
- [ ] Approve service SLOs, alert thresholds, paging, escalation and support coverage.
- [ ] Approve customer-specific RTO/RPO and complete backup/restore and revocation-recovery exercises.
- [ ] Exercise incident response for provider compromise/outage, signing-key compromise, token/revocation failure, tenant-isolation failure and sensitive-data leakage.
- [ ] Approve release/change, canary, stop conditions, rollback and customer communications.
- [ ] Confirm monitoring is useful while remaining within the approved privacy/no-persistence policy.

**Exit evidence:** named accountable owners, tested alerts and runbooks, accepted recovery evidence and signed operational readiness.

### Gate 6 — Controlled launch

- [ ] Complete isolated pre-production smoke tests against the exact immutable release artifact and configuration.
- [ ] Obtain explicit written authorization to deploy the Identity Core service to the named production environment.
- [ ] Deploy without weakening the production startup guard or no-persistence controls.
- [ ] Verify health, dependency readiness, origin protection, monitoring and disabled-route behavior.
- [ ] Obtain separate explicit authorization before enabling any customer/provider, country, product or verification route.
- [ ] Start with the specifically approved customer/cohort and rollout limits; monitor agreed SLOs and stop conditions.
- [ ] Record deployed SHA, artifact digest, configuration revision, approvals, operator, timestamps and results.

**Exit evidence:** approved production deployment record and, only where separately authorized, an activation record for each customer/provider/route. A successful deployment is not by itself permission to process live identity evidence.

## Work order and stop rules

1. Close Gate 1 and establish the exact candidate.
2. Complete Gate 2 using the first real non-production customer integrations.
3. Complete Gate 3 against the actual isolated deployment.
4. Complete Gates 4 and 5 with independent and accountable owners.
5. Execute Gate 6 only after the previous gates are evidenced and the required written authorizations exist.

Do not add unrelated product features, broaden the architecture, build a Metadusk credential database, add paid infrastructure, or activate a provider merely to make progress appear faster. Add code only when a demonstrated launch blocker requires it. Keep every gate marked **blocked** until its evidence exists; never infer completion from a template, synthetic fixture, green CI run or documentation update.

## Current verified blockers — read-only recheck 2026-12-06

- At the initial 2026-12-06 inspection, PR #141 was open, not draft and unmerged at head `54c71e37781f0d22409844eda3fb443540eccd6a`; those initial exact-head CI results are historical. The later exact-head checks are recorded below. GitHub showed no submitted reviews and no inline review threads. Complete file-by-file review, historical #64/#65 ancestry reconciliation, independent approval and main/base reconciliation remain open.
- Independent production assessment remains **NOT STARTED**. No signed independent report or production approval exists.
- TradeMate's customer-database authentication, metadata/OAuth state and PostgreSQL distributed rate-limiter adapters are implemented in the candidate; the new staging-only authentication conformance runner is included. None is qualified until the actual isolated TradeMate RDS migrations/roles/network path are verified and the redacted conformance reports pass. The PostgreSQL limiter is an accepted first-customer alternative to Redis/Valkey; Redis is not an additional prerequisite. The AWS account currently has no identified Ed25519 KMS signing key.
- DII and MTS intentionally share the current non-production subdomain and backend environment. The current Worker routes the MTS path under `/mts`; this is an implementation detail to verify against the agreed shared-backend contract, not a requirement to create separate subdomains. A Metadusk-owned custom domain can be attached later when acquired; it is not a source-consolidation or non-production testing blocker.
- The healthy `metadusk-identity-vpc` tunnel has historical OIDC ingress hostnames under `trademate.cfd`. Treat these as temporary cross-project configuration debt to resolve before exposing external OIDC flows; they are not a reason to split the shared DII/MTS backend or block non-production implementation. Do not mutate tunnel/DNS configuration without explicit approval. No Cloudflare resource was changed during the audit.
- AWS eu-north-1 read-only inventory confirms the customer-owned `trademate-db` PostgreSQL 18.1 staging instance is available, private, encrypted and deletion-protected; the TradeMate staging backend EC2 is running in its VPC. The MTS non-production EC2 is also running and its SSM agent is online. The DII-to-RDS network path and live database schema/role state remain unverified. No TradeMate resource has been changed. All five discovered KMS keys are symmetric encryption keys; none is an Ed25519 SIGN_VERIFY key. No ElastiCache Redis/Valkey cluster was returned. Use the existing TradeMate PostgreSQL rate-limiter adapter instead of adding Redis.
- DII production startup remains deliberately blocked by the production guard until approved customer providers and release controls are configured. MTS production verification POST remains deliberately disabled with HTTP 503 under the no-persistence release policy. MTS non-production host qualification does not equal MTS production readiness.
- Privacy/legal acceptance, provider agreements/DPAs, named operational ownership, recovery exercises, independent security assessment, and explicit production deployment/route activation authorizations remain outstanding.

This roadmap is a launch control, not permission to merge, deploy, activate a provider, alter DNS/tunnels/Worker bindings, provision paid resources or process live identity evidence. DII and MTS remain separate release and activation decisions.


## Non-production integration implementation update — 2026-12-06

Code changes now add an explicit MTS staging entrypoint (`npm run start:staging`) guarded by `NODE_ENV=staging`, `METADUSK_VERIFICATION_STAGING_APPROVED=true`, and sandbox-only Smile ID configuration. The default `npm start` remains production-forced. The shared Cloudflare Worker also rejects encoded slash, backslash and NUL paths before DII/MTS routing, and strips DII browser cookies from MTS requests while preserving bearer authorization. Regression tests cover these shared-host boundaries.

These changes are not yet deployed to the non-production host. Exact-head CI must pass before a staging rollout is considered; deployment still requires separate authorization.


## Verification update — shared non-production integration code

On code head `4e6b8574a0ac7e49e6cc13ab8b653fe0b184914c`, Verification platform CI run `47636098088` and GitHub-hosted staging smoke run `47636098061` both passed. CI includes the MTS production-image isolation checks and the new fail-closed staging image build/inspection, plus service tests, Identity Core tests, SDK/CLI, parser seccomp, SBOM and aggregate release gate.

The new MTS staging entrypoint and shared-host Worker isolation changes are source-only and have not been rolled out to the existing non-production host. The next deployment action requires a separately approved non-production rollout using sandbox-only configuration. Production remains blocked by the independent provider, security, privacy/legal, operational and authorization gates.


## Latest shared-host regression verification

Code head `64743b0321d4efbf6f9594003f8c6243e21371ca` passed Verification platform CI run `47636349927` and GitHub-hosted staging smoke run `47636349702`. This revision includes the final MTS response-cookie and redirect-prefix isolation regressions in addition to the staging entrypoint and encoded-path protections. No live non-production host or Cloudflare configuration was changed.


## Gate 2 implementation update — distributed rate limiter

Added an explicit staging/test conformance command for the customer-owned account-security rate limiter. It verifies atomic concurrent subject/IP thresholds, provider health and fail-closed handling of unknown policy actions using synthetic subjects and TEST-NET addresses. Reports are redacted and the CLI refuses production execution or writes without explicit authorization.

Verification platform CI run `47637639661` and GitHub-hosted staging smoke run `47637639517` passed on code head `b216a01f1c4e35fd00132bdf930140d30dc51ee5`. The conformance harness is implemented, but Gate 2 remains open until it is run against the actual selected customer-owned distributed limiter from separate processes/instances and outage/recovery evidence is reviewed. No backend deployment or provider activation occurred.


## Gate 2 implementation update — identity and account security provider qualification

Added staging/test-only commands `npm run conformance:identity-provider` and `npm run conformance:account-security`. The identity command loads a trusted customer provider and owner-only synthetic credential file only after production/write/tenant gates pass. The account-security command loads a trusted synthetic fixture module, requires tenant matching and session-revocation observation callbacks, and clears fixture tokens after execution. Both commands emit redacted reports and support optional provider/fixture cleanup.

Exact code head `72c1848e41f9c512736dbb6905888507dba24617` passed Verification platform CI run `47638193870` and staging smoke run `47638198453`. These are conformance tooling implementations, not provider qualification results. Gate 2 remains blocked until the actual isolated customer identity and account-security providers are exercised, with multi-instance, restart, revocation and outage evidence reviewed.


## Gate 2 implementation update — metadata/OAuth and signing provider CLI hardening

The metadata/OAuth and signing-key provider conformance entrypoints now enforce their safety gates before importing customer-supplied modules. Metadata requires a reserved tenant, tenant-bound synthetic identity, dedicated conformance client and explicit write authorization. Signing requires a reserved tenant, an exactly matching synthetic key namespace, and explicit signing plus rotation authorization. Both close providers when supported and redact CLI errors.

CLI isolation tests cover production refusal, missing authorization and invalid tenant/namespace values. This remains conformance tooling only: no customer metadata store or KMS/HSM provider has been selected or qualified. Exact-head workflow evidence is pending for the implementation revision; no deployment or provider activation occurred.

## Gate 2 and Gate 3 implementation update — Access assertion and parser readiness

The DII AWS workload OIDC boundary now rejects non-canonical or malformed Access JWTs, unexpected headers, missing subject/issued-at, invalid time claims and invalid RS256 signatures. The protected workload signing-key file is opened without following symlinks and must be owner-controlled, mode 0400/0600 and no larger than 16 KiB. MTS readiness now uses the same AF_UNIX socket ownership, mode and parent-directory trust validation as the actual parser request path.

Exact code head 51429388625d205dd2567b4f9b047b2e02e58293 passed Verification platform CI run 47640816197 and staging smoke run 47640816193. The code was validated with synthetic fixtures and isolated CI, not against live Cloudflare Access or an actual MTS host. No deployment, provider activation or infrastructure mutation occurred. Production remains blocked by the real-provider, independent security, privacy/legal, operational and written-authorization gates.

## Gate 2 and Gate 3 implementation update — independent limiter clients and MTS loader guard

Rate-limiter qualification now requires two independent clients created by the customer provider factory, with concurrent operations sharing the same authority and passing atomic subject/IP thresholds. Separate in-memory stores fail. The CLI validates synthetic tenant/subject and absolute module path before provider import and closes both clients. The MTS no-persistence guard additionally rejects non-literal dynamic import/require and createRequire usage.

Exact branch head 21dc7154290790b44ebc0c12fd51f12bea57f552 passed Verification platform CI run 47641353738 and staging smoke run 47641357575. True separate-process durability/restart/failover and real provider qualification remain open. No provider activation, backend deployment, infrastructure or secret mutation occurred.


## Gate 2 implementation update — WebAuthn and process-restart qualification

The delegated customer login flow now supports a customer-issued MFA challenge and TOTP/WebAuthn proof completion. The HTTP layer does not issue a session cookie before successful second-factor validation. Customer WebAuthn conformance tooling covers challenge expiry, tenant/subject binding, negative registration/assertion vectors, single-use concurrency, replay and session revocation. First-party recovery-code tests verify hashed one-time consumption.

Rate-limiter conformance now runs separate OS processes against the same provider authority, then terminates and replaces a worker to test counter survival across process restart.

Exact branch head 1a89cdda497c485011920a5af48151d125cb77be passed Verification platform CI 47643667783 and staging smoke 47643667775. These checks use synthetic fixtures and do not qualify real customer providers, host/region failover or backup/restore. Production remains blocked by real provider evidence, independent security assessment, privacy/legal acceptance, operational ownership and release authorization.


## Gate 2 implementation update — recovery, account lifecycle and WebAuthn

Delegated customer authentication now supports a provider-issued MFA challenge and TOTP, WebAuthn or recovery-code completion. Recovery codes are returned once after enrollment; the customer provider must store only one-way verifiers and consume codes atomically. The conformance runner tests verifier storage, tenant binding, concurrent consumption and replay.

Delegated account lifecycle now has a customer-owned adapter for 30-day deletion scheduling, current-MFA confirmation, password+MFA cancellation and fresh-session issuance. The adapter validates tenant-bound identities, schedule interval, session timestamps and active identity, and revokes invalid sessions. Customer-provider ownership blockers, retention/finalization, revocation of old sessions/refresh tokens/grants and atomic cancellation still require actual provider evidence.

Exact code head 8e7ba40251d89bbf9f2999052f3eb7605eef19ab passed Verification platform CI 47644892740 and staging smoke 47644892741. These are synthetic checks, not customer-provider qualification. Independent security review, privacy/legal acceptance, operational ownership, recovery exercises and written production authorization remain release blockers.


## 2026-12-06 — TradeMate first-customer implementation checkpoint

The user selected TradeMate as DII's first customer. This supersedes older instructions in this roadmap and provider runbooks that prohibited use of TradeMate infrastructure. The selected resource is the existing customer-owned **staging** database only; it is not a DII-owned database and is never available to MTS.

Verified read-only AWS findings in eu-north-1:
- RDS `trademate-db`: PostgreSQL 18.1, status `available`, private endpoint, encrypted storage, 20 GiB allocated, one-day backup retention and deletion protection enabled. The resource is tagged TradeMate/Staging.
- TradeMate staging backend EC2 and MTS non-production EC2 are running; both SSM agents report online. No host command was executed.
- Five KMS keys were listed and described. They are symmetric encryption keys; no `ECC_NIST_EDWARDS25519` / `SIGN_VERIFY` key was identified.
- No ElastiCache cache cluster was returned. The customer-owned PostgreSQL limiter adapter is available, so Redis/Valkey is not a launch prerequisite for the TradeMate profile.

Verified GitHub findings:
- PR #141 is open, not draft and unmerged at this checkpoint; the then-current head was `54c71e37781f0d22409844eda3fb443540eccd6a`.
- Exact-head Verification platform CI `47692617695` and Identity GitHub-hosted staging runtime smoke `47692617693` both passed.
- No submitted PR reviews or inline review threads are recorded.

Implementation completed in this candidate:
- Added `npm run conformance:trademate-auth`, a staging/test-only conformance runner for the existing TradeMate customer authentication adapter. It requires a reserved `mdi-conformance-*` tenant, a synthetic `.invalid` email, explicit write authorization and protected credentials. It verifies TradeMate scrypt authentication, active/verified policy, session issuance, persistence, revocation and the MFA path when enabled. It revokes the synthetic session and emits a redacted report.
- Added CLI safety tests proving production refusal and explicit-write-authorization requirements.
- Updated the DII provider runbook and provider/authentication documentation to use TradeMate's existing customer-owned RDS, migration set 063/064/065 and dedicated `trademate_identity_login` / `trademate_identity` role model.
- Documented PostgreSQL as the first-customer metadata and distributed rate-limit provider; no Redis service is to be provisioned for this integration.

Still blocked (not inferred complete):
- TradeMate database owner must confirm migrations 063/064/065 and role grants are applied on the isolated staging RDS. Repository presence of migrations is not proof of application.
- DII staging workload-to-RDS private network reachability, TLS CA configuration and secret injection must be verified without exposing credentials.
- Run the new authentication, metadata and rate-limiter conformance commands against the actual isolated staging database and retain redacted reports.
- Provision/identify an approved Ed25519 KMS signing key and least-privilege workload role; existing symmetric encryption keys cannot be used for Ed25519 signing.
- External OIDC issuer qualification, independent security/privacy/legal review, operational ownership, backup/restore and recovery exercises, and explicit production authorization remain separate launch gates.

No database migration was applied, no AWS/Cloudflare resource or secret was changed, no host command was run, no deployment occurred, and no production environment was touched.


### Additional network qualification finding — 2026-12-06

Cloudflare's live tunnel configuration routes the DII identity service to `metadusk-dii-identity:8788`; the active `metadusk-identity-vpc` tunnel connectors originate from the MTS non-production EC2 host. AWS places that host in VPC `10.80.0.0/16`. TradeMate RDS resides in VPC `172.31.0.0/16`. The two VPCs have no peering connection or Transit Gateway attachment. The RDS security group accepts TCP 5432 only from the TradeMate backend security group. No DII/MTS-to-RDS route is currently established.

This is a hard blocker for live TradeMate PostgreSQL conformance. The required change is a customer-approved private network path and a narrowly scoped security-group rule for the DII workload. No public RDS exposure, broad CIDR ingress, route-table change, peering connection or security-group change is authorized by this record.


### Cloudflare and exact-head CI recheck — 2026-12-06

- The live `metadusk-identity` Worker settings contain the distinct `DII_BACKEND` and `MTS_BACKEND` VPC service bindings.
- Cloudflare reports both `metadusk-identity-vpc` and `trademate-aws-staging` tunnels healthy, with four active connections each. The identity tunnel routes its DII email OIDC service to `metadusk-dii-identity:8788`; the TradeMate tunnel routes its API/feed origins to localhost ports 4000/3000.
- The identity tunnel's active connector origin matches the MTS non-production EC2 host. This confirms the DII/MTS origin is in the MTS VPC; it does not establish a route to the separate TradeMate RDS VPC.
- On exact PR head `dd61f056a7760731c49c8dee66a0e5ddd458ce28`, Verification platform CI run `47695851132` passed, including Identity Core tests, PostgreSQL integration tests, service tests/typecheck, SDK/CLI, container/parser isolation, both parser architectures, secret/dependency/SBOM checks and production-release-gate verification.
- Identity GitHub-hosted staging runtime smoke run `47695851145` passed, including delegated runtime preflight, OIDC discovery/JWKS and synthetic login/session/revocation HTTP checks.
- The new `conformance:trademate-auth` runner is covered by unit/CLI safety tests in CI; it has not been run against the actual TradeMate staging RDS because the private network path and live schema/role state remain blocked.

These are non-production source and synthetic-CI results only. They do not qualify the live TradeMate database, external customer provider, AWS signing key or production release.


### DII container egress isolation — 2026-12-06

The current first-party DII Compose profile attaches the Identity service only to the internal Docker network `metadusk-dii-private`. The restricted `dii-email-egress` proxy is the only service attached to the separate external-egress network. This is intentional isolation, but it means the DII PostgreSQL client cannot directly reach TradeMate RDS even after an AWS VPC route and security-group rule are added.

The remaining network implementation must preserve that boundary: provide a DII-only, destination-restricted database path to TradeMate staging RDS without attaching MTS to the database path and without granting DII unrestricted outbound internet access. This requires an explicit customer/owner-approved network design before changing the Compose topology or AWS networking. Do not weaken the existing internal-only DII/MTS service boundaries to make the database test pass.


### TradeMate adapter defect correction and latest code verification — 2026-12-06

- Fixed the TradeMate PostgreSQL metadata-store readiness query: its tenant-scoped query helper now has a matching $1 placeholder. The PostgreSQL test double now rejects non-placeholder parameter binding, and the regression test asserts the tenant binding.
- Added the staging/test-only conformance:trademate-auth runner and CLI safety tests for the existing TradeMate authentication adapter. It requires explicit write authorization and reserved synthetic .invalid account data, exercises session issuance/verification/revocation and the MFA path when enabled, and redacts output.
- Code head f14bda6f34b07b51db8dffaad59b84b5ddb49c70 passed Verification platform CI run 47696275294 and Identity staging runtime run 47696275370. Identity Core tests, PostgreSQL integration tests, the new CLI safety tests, OIDC discovery/JWKS smoke and synthetic login/session/revocation all passed.
- The latest branch head e9f460b1d69c8bfcd38b79779afd1d295c2dd925 contains documentation-only network findings after that code head; Verification platform CI rerun 47696561318 was queued at the time of this record.
- No live TradeMate RDS conformance has been run because the DII-to-RDS network path and DII-only database egress boundary remain unresolved.


### Customer-mode deployment and KMS role boundary — 2026-12-06

The repository has two distinct DII deployment profiles:
- The generic delegated/customer profile uses `IDENTITY_AUTHORITY=customer`, `IDENTITY_PERSISTENCE=memory`, no automatic migrations, and customer-owned authentication/metadata adapters.
- `docker-compose.metadusk.yml` is the separate first-party Metadusk-authority profile. It sets `IDENTITY_AUTHORITY=metadusk`, requires local PostgreSQL and automatic staging migrations, and runtime code rejects customer-owned authentication/metadata adapters in that mode.

TradeMate's selected customer integration must use customer mode, not the first-party profile. Cloudflare's DII tunnel origin is named `metadusk-dii-identity:8788`, which matches the first-party Compose container name. This suggests a profile mismatch worth verifying, but does not prove which Compose file is active on the live host. No host command was run. Preserve the same hostname/route; do not start a conflicting container or switch profiles until the current service is inspected through an approved read-only operator path.

The MTS non-production EC2 instance profile is attached to `MetaduskMTSNonProdSSMRole`. Its inspected permissions are limited to SSM core, the Smile ID sandbox secret, and the Cloudflare tunnel token parameter/decryption key. It has no KMS `Sign` permission. No Ed25519 KMS signing key was found. Do not add `kms:Sign` to the shared MTS role. The DII KMS signer needs a pre-provisioned, correctly tagged Ed25519 key and a DII-only temporary credential source; the KMS adapter supports container credential URIs and should have EC2 metadata fallback disabled until that source is available.

These are non-production configuration/identity boundaries. No Compose profile was switched, no IAM policy/key was created or changed, and no host command or deployment was performed.


### TradeMate lifecycle-state correction and final code-head validation — 2026-12-06

TradeMate's existing users table permits `pending`, `active`, `suspended` and `closed` account states. The DII customer identity contract intentionally exposes active, suspended and closed identities; a pending account is now returned as not resolvable rather than causing an invalid-provider-record error. Regression coverage verifies all four states.

Latest implementation code head: `9000dd4882355a3dfd3b947b1c216bb026d40572`.
- Verification platform CI run `47697448211`: passed. Identity Core tests, PostgreSQL integration, customer-auth CLI safety tests, pending/active/suspended/closed lifecycle tests, MTS isolated runtime, Compose, SDK/CLI, both parser architectures, secret/dependency/SBOM and production release-gate checks all passed.
- Identity GitHub-hosted staging runtime smoke run `47697448187`: passed, including first-party PostgreSQL account-security integration and synthetic provider/OIDC/JWKS/authentication/session/revocation checks.
- No live TradeMate RDS conformance has been run. The separate-VPC route, DII-only database egress, live migrations/roles, KMS Ed25519 key and DII-only KMS credential source remain outstanding.


### TradeMate staging network and KMS provisioning — 2026-12-06

Approved non-production AWS changes completed:
- Created and accepted VPC peering `pcx-09061511f52e66112` between the DII/MTS host VPC (`10.80.0.0/16`) and TradeMate staging RDS VPC (`172.31.0.0/16`); enabled DNS resolution in both directions.
- Added the DII host subnet route to the TradeMate VPC and the return route only to the DII host subnet `10.80.1.0/24`.
- Added TCP 5432 egress from the DII/MTS host security group to the TradeMate VPC and RDS ingress from the DII host private IP `10.80.1.64/32`. No public RDS ingress or production network changes.
- Provisioned two enabled `ECC_NIST_EDWARDS25519` `SIGN_VERIFY` KMS keys for tenant/namespace `trademate-staging`, tagged for `identity-signing`.
- Created `MetaduskDIITradeMateKmsSignerRole` with OIDC trust restricted to the existing non-production DII issuer, audience `sts.amazonaws.com`, and subject `metadusk-dii-identity`. Its inline policy allows only DescribeKey, GetPublicKey, ListResourceTags and Sign on those two keys; Sign is restricted to `ED25519_SHA_512`. The MTS EC2 role was not changed.

The DII-only egress implementation is being added to the existing PR #141 branch: DII remains on internal networks; only the fixed-destination database/STS proxy is attached to a separate egress bridge. The proxy does not accept arbitrary destinations and MTS/email relay are not attached to the database network. The customer Compose profile has not yet been deployed.

Remaining customer-side tasks: verify/apply TradeMate migrations 063–065 using the TradeMate migration process; verify/create the restricted `trademate_identity_login` credential and role grants; create a secret containing only that DII login URL and the TradeMate TOTP key; install the RDS CA bundle; deploy the customer Compose profile in non-production; run actual authentication, metadata and rate-limiter conformance against the live staging RDS. No DB migrations, role/password changes, secret values or service deployments have been made.


### TradeMate DII customer secret provisioning — 2026-12-06

- Created the customer-owned placeholder secret `trademate/staging/dii-identity` (currently `{}`, no credentials yet).
- Created DII-only role `MetaduskDIITradeMateCustomerSecretReaderRole`, trusted to the existing DII OIDC issuer/audience/subject and granted only `secretsmanager:GetSecretValue` on that exact secret.
- Added `secretsmanager:PutSecretValue` on the exact secret to the existing TradeMate staging publish role; no broader secret access added.
- TradeMate PR #391 is merged to main at `9a780cace72897368612cb5505377ec885634324`. Its protected staging credential workflow now sets/verifies the dedicated `trademate_identity_login` password and writes only the DII database URL plus TOTP encryption key into the dedicated secret. It has not been manually dispatched.
- Added `install-trademate-customer-env.mjs`: on the DII host it uses the DII OIDC key to assume the read-only secret role, fetches the one secret, validates the fixed proxy/database/user/TOTP constraints, and atomically writes a root-only env file. It does not print or persist temporary AWS credentials.
- No database password was set, no secret value was written, and no customer Compose deployment occurred.


### Final staging checkpoint — 2026-12-06

TradeMate PR #391 is merged to main at `9a780cace72897368612cb5505377ec885634324`. The workflow code now sets and verifies the DII customer login credential and populates the dedicated secret. The lockfile also patches `cross-spawn` 7.1.0 to 7.1.2 and `minimatch` 11.0.9 to 11.0.10; the PR-head security scan and required CI passed. The ten required checks on the post-merge main SHA are currently running. Protected workflow sequence remains: role bootstrap, migrator/DII credential setup, then database migrations.

The empty placeholder secret ARN is `arn:aws:secretsmanager:eu-north-1:661406600284:secret:trademate/staging/dii-identity-uggRYP`; DII-only reader role ARN is `arn:aws:iam::661406600284:role/MetaduskDIITradeMateCustomerSecretReaderRole`. The secret is not yet populated.

Latest Cloudflare read-only status: the `metadusk-identity` Worker retains separate `DII_BACKEND` and `MTS_BACKEND` bindings; both `metadusk-identity-vpc` and `trademate-aws-staging` tunnels are healthy with one current connection each. DII OIDC metadata/JWKS and token routes continue to resolve to `metadusk-dii-identity:8788`.

No DB roles/passwords, migrations, secret values, or service deployment/cutover have been applied.


### DII host secret-sync runtime — 2026-12-06

Installed official Node v24.22.1 Linux x64 on the non-production DII host after verifying the vendor SHA-256. It is available at `/opt/node24/bin/node` and `/usr/local/bin/node-24`; AWS CLI v2.38.0 is already installed. No default system `node` symlink was created. The root-only secret sync script can be invoked after the updated source is present in the V2 checkout. The script has not been run because the DII customer secret is still empty.

## 2026-12-08 — reviewed staging deployment and customer database path

- DII public staging preview was rebuilt from merged main commit 1fc46f5a7b64c90e14a765aed188e7ed03e06386, which includes the PostgreSQL runtime-role ownership guard. The new preview container is healthy and carries that exact source revision. It remains the explicitly ephemeral profile (IDENTITY_STAGING_EPHEMERAL_PREVIEW=true, in-memory persistence); this is not durable first-party account authority qualification.
- After the Cloudflare DII VPC service was pointed at the new preview container, public DII liveness, readiness, OIDC discovery and JWKS returned HTTP 200. The unauthenticated /v1/identities/me endpoint returned the expected HTTP 401.
- MTS public liveness, readiness, parser readiness and catalogue returned HTTP 200. Verification readiness remains HTTP 503 by design; no external verification provider was activated.
- The selected customer-owned TradeMate staging RDS PostgreSQL 18.1 instance is available, private, encrypted and deletion-protected. The existing private VPC peering path and RDS security-group rule permit the DII staging host to reach TCP/5432. No route, security group or database configuration was changed during this check.
- The initial TLS check exposed that the host default trust store did not include the Amazon RDS CA. The official AWS eu-north-1 CA bundle was installed at /etc/metadusk-identity/rds-eu-north-1-bundle.pem as root-owned mode 0644. A PostgreSQL STARTTLS handshake then passed CA-chain and hostname verification. The repository change to consume this file through IDENTITY_POSTGRES_SSL_CA_FILE is pending review in PR #155.
- The protected DII staging parameter path currently has no runtime database credential, and RDS IAM database authentication is disabled. The restricted login, database migration/role state and runtime connection are therefore not qualified. Do not activate the durable overlay or claim DII durability until those checks pass.
- No production service, route, database schema, credential, IAM policy or paid infrastructure was changed. The previous DII preview container was preserved for rollback.

**Launch interpretation:** the public staging preview is live and smoke-tested, but DII first-party durability, remote KMS signing, provider conformance, MTS verification, independent security/privacy acceptance, operational recovery and production authorization remain open.


## 2026-12-13 — DII commercial plans and pricing foundation

Added a versioned machine-readable catalogue at `apps/identity-core/config/commercial-plans.json` and commercial architecture at `docs/commercial/DII-PLANS-AND-PRICING.md`. The installation-mode guide now links the three technical modes to their corresponding commercial plans.

- DII Standalone is the entry plan and must disclose volatile state and unavailable durable protocol capabilities.
- DII Customer Database is the professional plan; customers pay for DII licensing and explicitly defined DII usage, not for database infrastructure they own and operate.
- DII with Metadusk MIS is a future premium plan, marked unavailable and not sellable until MIS and its DII adapter are released and qualified.
- Catalogue supports monthly/annual subscription structure and defined usage-meter identifiers for active identities, billable identity operations and (future MIS only) managed storage.
- All price values and numeric allowances remain unset pending commercial approval. No checkout, payment provider, billing webhook, subscription enforcement, customer billing data or production infrastructure was implemented or changed.
- Installer selection and billing remain separate boundaries. Entitlements cannot enable unsupported runtime capabilities; plan changes require customer consent; persistence-mode changes require reviewed data migration/cutover.
- This is a commercial foundation only, not evidence of exact-head CI or independent review. Verify the current PR head and run the applicable validation before merge.



## 2026-12-13 — DII plan selector implementation

Added `apps/identity-core/scripts/installation-plan-selector.mjs`, exposed as `npm run plans`, with tests in `apps/identity-core/test/installation-plan-selector.test.mjs`.

- Lists all three commercial plans from the versioned catalogue.
- Resolves a plan ID into a structured handoff with installation mode, capabilities, exclusions and release-approval requirement.
- Fails closed for unavailable plans; MIS cannot be selected while under development.
- Customer Database remains visible but unavailable until commercial release approval is recorded.
- Does not generate runtime configuration, collect payment details, create subscriptions, validate paid entitlements or deploy infrastructure. These are deliberate boundaries until the customer installer and billing authority are implemented.
- Tests cover catalogue completeness, standalone handoff, unavailable Customer Database/MIS plans, unknown selections and prevention of invented prices/allowances.
- CI must be checked at the latest branch head before treating the selector as verified.



- Corrected the standalone installation guide to match the implemented runtime: no signing provider or signer secret is required because OAuth/OIDC token issuance, JWKS publication and federation are disabled in standalone mode. The health-check description now reflects the built-in local limiter rather than a managed signer.


## 2026-12-14 — DII installation configuration handoff

Added `apps/identity-core/scripts/installation-config-generator.mjs`, exposed as `npm run configure:plan`, with focused tests in `apps/identity-core/test/installation-config-generator.test.mjs`.

- The selected Standalone plan now produces a concrete, non-secret environment configuration draft from the approved plan catalogue.
- The generated draft explicitly selects the standalone runtime, built-in memory persistence and local bounded rate limiter; it does not add a database, customer OIDC provider, metadata API, distributed limiter or signer dependency.
- The generator validates the HTTPS issuer and non-placeholder token audiences, writes with owner-only file permissions, refuses to overwrite an existing file, and never accepts credentials or prints secrets.
- The draft deliberately keeps production release approval false and uses a qualification-only release ID. It is not a deployable production authorization; a separately approved release process must replace those values.
- Customer Database and MIS configuration generation remain blocked while their commercial/release availability gates are closed. No automatic migrations, billing, checkout, entitlement issuance, deployment or infrastructure changes were added.
- Exact-head GitHub Actions for commit `3755249c9f5b24177b3e89c3332bb47be41316b7` passed all six workflows: Verification Platform CI, staging runtime smoke, provider/VPC qualification, production image publisher validation, production provider configuration validation and signer Worker configuration validation.
- This confirms the branch workflows passed; it does not authorize PR merge or production release. The PR remains open and unmerged.


## 2026-12-14 — DII commercial entitlement trust contract

Added `docs/commercial/DII-ENTITLEMENT-VERIFICATION-CONTRACT.md` and linked it from the plans/pricing document.

- Defines the required signed claims, tenant binding, plan/mode matching, validity, status, usage limits, overage, key rotation, revocation freshness, auditing and mode-change controls.
- Separates the future commercial entitlement authority from DII's identity-token signer. No implicit reuse of identity signing keys.
- Establishes fail-closed behavior: plan selection and client-supplied plan IDs are not proof of payment; no commercial issuer or trusted entitlement key set exists today.
- Runtime entitlement enforcement is intentionally not enabled until Metadusk approves the commercial system of record, issuer, signing/key custody, tenant mapping, revocation transport, validity window and durable usage-counter authority.
- No payment provider, checkout, billing data, signing key, entitlement secret, runtime entitlement endpoint or infrastructure was added.


## 2026-12-14 — owner decision: launch both identity authorities

The owner confirmed that DII must launch with **both** delegated identity and first-party Metadusk identity authority. This decision supersedes older roadmap language describing first-party authority as deferred or out of scope for the initial delegated-only launch.

- Added [DII Dual Identity Authority Launch Contract](../architecture/DII-DUAL-IDENTITY-AUTHORITY-LAUNCH-CONTRACT.md), separating the identity-authority dimension from the persistence/deployment dimension.
- Delegated identity remains the existing `delegated-production` runtime path.
- First-party Metadusk identity is a required parallel launch path. PR #229 now implements the dedicated release-gated `first-party-production` runtime/preflight profile and includes a customer environment template plus installation/migration guide.
- The first-party path is configured for durable customer-owned PostgreSQL, customer-applied versioned migrations, read-only schema/checksum verification, least-privilege runtime access, TLS verification, AWS KMS Ed25519 signing, PostgreSQL distributed rate limiting, encrypted MFA secrets and health-checked Cloudflare email delivery.
- This is an implementation milestone, not production acceptance. PostgreSQL 16 CI passes cross-instance TOTP/recovery, concurrent reset, peer-visible session invalidation, refresh-token replay/family revocation and real non-owner runtime-role tests; first-party production preflight rejects PostgreSQL URL TLS overrides. Real customer-database CA/hostname/schema qualification, managed signer/email provider qualification, operational recovery and independent security/privacy review remain open. Release approval remains false; no production artifact or infrastructure was activated.
- Both authority tracks require separate staging and production acceptance evidence, tenant-isolation tests, account lifecycle and revocation checks, security/privacy/operations approval and controlled rollout.
- MIS remains a future persistence option only; it is not a prerequisite for either authority.
- This is an architecture and roadmap decision, not merge or production authorization. No production resources, routes, secrets, customer databases or live identity data were changed.


## 2026-12-14 — shared storage-mode conformance evaluator

- Added `apps/identity-core/src/storage-mode-conformance.mjs`, a mode-neutral parity evaluator.
- The evaluator requires the full 3 storage modes × 2 independent identity-authority profiles matrix.
- Each of the six cells must pass the same 18 capability checks covering registration, proofing, authentication, lifecycle, MFA, sessions, OAuth/OIDC state and consent, audit/history, privacy, tenant isolation, abuse controls, signing and key rotation.
- Missing/duplicate cells, missing/duplicate checks, unsupported modes, contract-version mismatches and failed checks fail the aggregate result.
- Reports deliberately omit arbitrary input fields and never echo tenant IDs, credentials or provider errors.
- The evaluator always returns `productionQualified: false`. It aggregates declarations; it does not execute adapters, authenticate CI provenance or independently verify provider test evidence.
- Added eight unit tests and `npm run conformance:storage-mode-contract`.
- This batch does not yet adapt the existing customer identity/account-security/metadata/OIDC/signing runners to emit the common contract. It does not qualify standalone, TradeMate Choice 2 or MIS.


## 2026-12-14 — conformance runner inventory and evidence gaps

- Added [DII storage-mode conformance runner inventory](../architecture/DII-STORAGE-MODE-CONFORMANCE-RUNNER-INVENTORY.md), mapping the existing delegated identity, account-security/MFA, WebAuthn, metadata/OIDC, rate-limiter and signing runners to the shared 18-check contract.
- Recorded first-party coverage separately: implementation and PostgreSQL tests exist, but a normalized first-party runner is still needed.
- Identified explicit missing executable evidence for registration, proofing, session expiry, audit/history, privacy export and privacy deletion; documented other checks that require normalization across all six cells.
- Recorded current mode status: standalone and MIS have no complete shared-matrix runners identified; customer-owned delegated and first-party implementations exist but are not yet adapted to the shared contract. None is qualified by this inventory.
- Defined integration safeguards: reports must come from executed synthetic runners, missing evidence fails closed, and the shared evaluator remains non-qualifying. No production infrastructure, customer database or live identity data was changed.


## 2026-12-14 — runner evidence normalizer implementation

- Added `storage-mode-runner-evidence.mjs` to normalize known granular runner outputs against explicit shared capability mappings.
- Requires known runner IDs, UUID run IDs, recognized per-runner check IDs and boolean results. Missing evidence remains incomplete; unmapped capabilities are explicit.
- Output is redacted and marked `evidenceAuthenticated: false`; observed passes are `observed-pass-unverified`. The normalizer does not execute runners or establish provenance and cannot qualify production.
- Added focused tests and `npm run conformance:storage-mode-evidence`.
- Registration, proofing, identity lifecycle, session expiry, audit/history, privacy export and privacy deletion remain unmapped. The interactive OIDC runner output has since been standardized and mapped; it remains an explicitly approved staging/test operation.
- No provider, database, infrastructure or live identity processing was activated.


## 2026-12-14 — OIDC conformance output standardization

- Standardized the active OIDC authorization-code conformance runner output with a generated UUID run ID, runner contract version, top-level pass status and per-check objects.
- Removed the synthetic tenant identifier from successful output and stopped echoing raw exception text on failure.
- Added the OIDC runner to the evidence normalizer for OAuth/OIDC, session validation and revocation observations, plus a focused test.
- OIDC conformance remains an explicitly approved interactive staging/test operation; this code change did not execute it or activate a provider.


## 2026-12-14 — delegated registration authority check

- Extended the customer identity-provider conformance runner to call the delegated adapter's registration method using synthetic-only values and require the explicit `IDENTITY_REGISTRATION_DELEGATED` / HTTP 409 boundary response.
- This verifies that delegated DII does not create shadow customer accounts. It is not a positive first-party registration test and is not treated as a generic registration pass in the storage-mode evidence normalizer.
- Added the check to the runner's test fixture and recognized its report ID. No account was created and no external provider was called.


## Coordinated implementation batches 1–3 — 2026-12-15

**Working branch:** `integration/dii-batches-1-3`, created from PR #242 head `2da520755d3500482cb63e4ac137a90281263e29`. This is an integration candidate only; it is not merged or release-approved.

### Batch 1 — PR consolidation
- PR #241: runtime capability discovery, separate branch `feature/dii-runtime-capability-discovery`, head `b749cd14980f6938a66f8f15c17696ddc28b1a3f`.
- PR #242: six-cell storage-mode runner and native identity provider, head `2da520755d3500482cb63e4ac137a90281263e29`.
- PR #244: portable identity/state authority hardening, head `a66722f8161e0fc428fc819463c3b6fdb57e6980`.
- All three branches share merge base `79b649376b13b87878a85dd002344115018e1ff8`; #242 and #244 have 77 and 74 unique commits respectively. Do not merge either branch wholesale or assume one contains the other.
- Integration branch currently carries PR #242 as its starting point and the portable credential, WebAuthn, signed audit-receipt, OIDC state adapter and conformance implementation from PR #244. PR #241 capability discovery is still to be integrated.

### Batch 2 — portable state and identity lifecycle
- Portable authority contract v1.1, HTTPS authority adapter, fail-closed runtime composition, tenant-bound OIDC state adapter and portable credential service are integrated from PR #244.
- Runtime requires DII-trusted Ed25519 audit-verification public keys.
- Holder proof is cryptographically verified and its sign counter is forwarded to the authority's atomic challenge-consumption operation. Production authority must enforce authenticator credential binding and counter policy; live authority evidence is not yet available.
- No durable authority backend has been selected or qualified. Memory-backed standalone remains development/CI preview only.

### Batch 3 — audit and authenticator assurance
- Signed receipt verification is integrated; signed receipt digest is explicitly not accepted as append-only proof.
- Staging conformance records append-only integrity as failed until a signed checkpoint, inclusion proof, consistency proof and durable rollback-resistant witness protocol are qualified.
- WebAuthn cryptographic assertion verifier and regression tests are integrated. Atomic counter enforcement and full authenticator registration/replacement lifecycle remain open.

### Current integration validation
- PR #242 prior exact-head push CI: successful, but does not validate this integration branch.
- PR #244 recorded head has no workflow runs/status checks.
- No tests have yet been run on this integration branch. Do not infer success from source transfer or earlier PR checks.
- The two commits on `main` still need inspection and reconciliation before PR creation/merge.
- PR #241 runtime-capability discovery is not yet ported into this integration branch.

### Safety boundary
No PR was merged, no production image was published, no provider was activated, and no AWS, Cloudflare, tunnel, route, database or production identity configuration was changed.

## Coordinated batches 1–3 implementation update — 2026-12-15

**Integration branch:** `integration/dii-batches-1-3` (created from PR #242 head; not merged or release-approved).

### Batch 1 — consolidation work performed
- Ported PR #241 runtime capability discovery into the integration candidate: capability document builder, HTTP endpoint, service capability metadata, tests and architecture documentation.
- Carried forward PR #242 native DII issuer and six-cell storage-mode process runner.
- Ported PR #244 portable credential authority hardening: HTTPS adapter, tenant-bound OIDC state adapter, trusted audit-key verification, WebAuthn assertion verifier, portable credential lifecycle, recovery/issuance compensation and conformance runner.
- Carried forward `main` production image security changes from PR #251 and #252: single-platform scan-compatible publishing, ECR critical/high vulnerability gate, Debian security package update and reviewed `.gitleaksignore` fingerprints. This is a content reconciliation; branch history remains two commits behind `main` and has not been rebased.
- Existing PRs #241/#242/#244 remain open pending exact-head CI and integration review. No old PR has been merged or closed.

### Batch 2 — state authority and authenticator lifecycle
- Added portable authority contract v1.2.0 with explicit guarantees for authenticator credential binding, counter policy and atomic counter/challenge update.
- DII now rejects successful challenge-consumption responses unless the authority attests credential binding, counter acceptance and the counter mode.
- Added regression coverage proving missing authority counter attestations fail closed.
- Real authority backend remains unselected/unqualified. No vendor or persistence service has been provisioned.

### Batch 3 — audit and cryptographic assurance
- Integrated DII-trusted Ed25519 audit-receipt signature verification and explicit separation of signature verification from append-only verification.
- Integrated WebAuthn cryptographic assertion verification and documented the authority's counter and atomicity obligations.
- Append-only history is still not qualified. A signed receipt digest is not a Merkle inclusion/consistency proof. Signed checkpoints, inclusion/consistency proofs and durable rollback-resistant witness state remain required.
- Full authenticator registration/enrollment/replacement lifecycle and real authority multi-instance counter tests remain open.

### Validation and branch state
- Latest known main: `fb242bd06e6a7ed47ddd18bcc892db82c2a546ec`.
- Merge base: `79b649376b13b87878a85dd002344115018e1ff8`.
- Integration candidate includes the content changes from main's two commits (#251 and #252), but Git history still reports two commits behind. No rebase/force update was performed.
- CI must run against the exact integration head before any test-pass claim. Earlier PR CI does not validate this combined candidate.
- The six-cell matrix has not been run against six real provider cells; portable authority conformance has not been run against a selected real authority.
- No production image was published, no deployment/route/tunnel/provider/database configuration was changed, and no live identity processing was enabled.

## Batch 3 cryptographic audit implementation update — 2026-12-15

- Added a portable RFC 6962-style Merkle inclusion verifier for signed tenant-bound audit checkpoints.
- The verifier checks the DII-trusted Ed25519 checkpoint signature and key ID, tenant/receipt/digest binding, sequence-to-leaf-index binding, bounded sibling path and root hash.
- The portable identity service now reports inclusion verification separately from receipt-signature verification.
- The portable authority conformance runner now has a separate Merkle-inclusion gate. It continues to fail append-only integrity until consistency proofs between checkpoints and a durable rollback-resistant witness are implemented and qualified.
- Portable authority contract v1.2.0 now requires Merkle inclusion, checkpoint consistency and rollback-resistant witness guarantees.
- Regression tests cover single-leaf and two-leaf inclusion plus tampered paths, cross-tenant leaves, invalid signatures and future checkpoints.
- No exact-head CI result is claimed until the workflow completes for the current PR #254 head.


### Additional first-party runtime integration gap — do not overlook

The portable credential runtime factory and its durable OIDC state adapter are implemented, but they are not yet wired into the main production HTTP runtime in index.mjs. The public first-party standalone registration/authentication routes and identity-service adapter are not complete. The current WebAuthn work verifies assertions; authenticator attestation/registration and replacement lifecycle are not yet qualified. Therefore the portable credential code must not be described as an end-to-end standalone first-party login flow. This is a Batch 2/3 implementation task, not a production-ready capability.


### Exact-head CI feedback and corrections — 2026-12-15

- First full integration run #49574317563 (head 74c11d4) executed the Identity Core suite and found two concrete defects: the portable credential service referenced a missing bounded audit-receipt validator, and the two-leaf Merkle unit test omitted the expected trusted key ID.
- Added the missing bounded receipt validator and corrected the test's trusted key binding.
- A new full CI run was queued for head d9e4a76a0e7645c4fe98b9bc66698bccc8e3ec74. Its result is pending; the earlier run is a failure and must not be counted as passing.


### Exact-head CI qualification — 2026-12-15

- Combined integration CI run **#49575258212** completed successfully on head `c750bd056b17e981f16ee82649f5680c24aaa54d`.
- All 12 workflow jobs passed, including Identity Core unit + PostgreSQL integration tests, service tests/typecheck, SDK builds/tests, CLI tests, container/Compose validation, MTS isolated runtime qualification, x86_64/aarch64 seccomp, secret/dependency/SBOM checks and the release-boundary gate.
- This is a code/CI pass only. It does not qualify a real portable authority, run the six-cell matrix against six real providers, complete append-only witness qualification, approve production, or override the independent review and recovery gates.


## Batch 3 — independent audit checkpoint witness implementation — 2026-12-15

- Added `portable-audit-merkle-consistency.mjs` with signed checkpoint verification and RFC 6962-style consistency proof validation for old-to-new tree checkpoints.
- Added `portable-audit-checkpoint-witness.mjs`, which requires a separately supplied durable witness with tenant-scoped read and atomic compare-and-set advance operations. It verifies the signed bootstrap checkpoint, rejects rollback and same-size forks, requires consistency proofs for extensions, and fails closed on witness CAS conflicts.
- Added tests for first-checkpoint bootstrap, monotonic advancement, rollback/fork rejection, invalid consistency proofs, tenant binding and CAS races.
- This is the DII-side verifier and witness orchestration only. No independent witness backend or endpoint has been selected, provisioned or qualified; no claim of production rollback resistance is made until that external witness is independently operated and passes live multi-instance conformance.
- Exact-head CI run #49578107113 was triggered for head `ae5572ad176c5e6b7fc4e577c85c880c3702d4cf`; it was pending at the time of this documentation update. The previous consistency-verifier run #49577050850 is not a substitute for this latest witness implementation's exact-head result.
- The integration branch remains draft PR #254 and must not be merged until the first-party runtime, authenticator lifecycle, external witness qualification and branch reconciliation are complete.


## Repository recheck and close-out correction — 2026-12-15 16:41 UTC+1

This section supersedes earlier Batch 1–3 statements above wherever they describe the latest branch head, audit implementation or CI state.

- Current integration head at recheck: `b11fd8cb189c55a6c7ea949af4601fd9d1ffa3a4` on `integration/dii-batches-1-3`; PR #254 remains open, draft and unmerged.
- Exact-head push workflow run [#49578573192](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/actions/runs/49578573192) completed successfully: all 12 jobs passed. This validates that commit's CI suite only; it does not establish live portable-authority, witness, six-cell or production qualification.
- The branch comparison against current `main` reports 147 commits ahead and 6 behind, with merge base `79b649376b13b87878a85dd002344115018e1ff8`. Main currently resolves to `3a7007bfc445b16bb8ca9e08a80add0fad5fb81e`. The branch has not been reconciled with those six commits; no rebase, force-push or merge was performed.
- The latest branch DOES contain the Merkle consistency verifier, DII checkpoint-witness orchestration and HTTPS witness adapter. Earlier text saying consistency verification is still unimplemented is stale. The DII-side algorithms and adapters are present, but the independently operated durable witness backend is still unselected and has not passed live conformance. Production rollback resistance is therefore not qualified.
- The portable identity runtime factory still is not composed into `apps/identity-core/src/index.mjs` or the main HTTP server. The standalone production profile still has no first-party identity lifecycle adapter and deliberately sets native OAuth/OIDC issuance to unavailable. There is no complete end-to-end standalone first-party registration, authentication, session, MFA/recovery and token-issuance path.
- WebAuthn assertion verification and counter-policy enforcement are present. Authenticator attestation/enrollment and replacement lifecycle, including real multi-instance counter concurrency against the selected authority, remain incomplete/unqualified.
- The portable authority endpoint is an abstract external state-authority contract, not a selected provider. Its readiness response and declared guarantees are not independent evidence. No provider has been selected, provisioned or tested live.
- The six-cell evaluator and process runners exist, but no six-cell matrix has passed against six real, supported launch cells. MIS remains optional and must not block the standalone or customer-owned launch profiles.

### Batch 1–3 close-out gate

Do not mark these batches complete or begin Batches 4–6 until all of the following are true: (1) finish and test the first-party standalone runtime integration without process-local identity shadow state; (2) complete WebAuthn enrollment/attestation/replacement and real counter concurrency qualification; (3) select and run live conformance against a durable portable authority and independently operated audit witness; (4) pass the required supported launch-profile/storage-mode matrix; (5) reconcile the six-commit main divergence, review the final diff, and obtain exact-head green CI after reconciliation. No merge, deployment, provider activation or production identity processing is authorized by this roadmap update.


## Scope correction after inspecting current main runtime — 2026-12-15

Do not conflate `IDENTITY_RUNTIME_PROFILE=standalone` with DII's first-party production authority. The current `main` `apps/identity-core/src/index.mjs` already contains a distinct `first-party-production` profile, Metadusk-owned authority selection, PostgreSQL persistence, managed signing-key and distributed rate-limit provider requirements, first-party account-security provider loading, email delivery, and the native OAuth/OIDC server construction path. The standalone profile is explicitly a single-instance non-durable mode and intentionally disables token issuance; it is not the production first-party launch profile. Therefore the prior blanket wording that "first-party production runtime is absent" is inaccurate. The remaining work is to compare the existing `first-party-production` composition with the portable credential/state authority contract and determine the precise missing integration points, not rebuild registration/authentication/MFA/OIDC already present. Batch close-out should be based on a targeted gap list and current tests, not a generic reimplementation checklist.


## Latest continuation — 2026-12-15

- Current PR #254 head: `e17dfd457bfe8bf9197e4648ae4b6ad257f5a42a`.
- Exact-head push workflow run [#49580372008](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/actions/runs/49580372008) passed all 12 jobs. Jobs include Identity Core tests, SDK build/tests and typechecks, CLI, service typecheck/tests, container/Compose, seccomp x86_64/aarch64, secret/dependency/SBOM, MTS isolated runtime and release-gate verification.
- Corrected PR #254 body to reflect the existing first-party production composition in current `main` and explicitly prevent rebuilding existing native registration/authentication/MFA/OIDC capabilities. The remaining review is scoped to the portable credential/state authority, authenticator lifecycle gaps proven by tests, live authority/witness conformance only if needed for launch, and the actually supported storage-mode matrix.
- Current branch comparison: 149 commits ahead and 6 behind `main`; merge base `79b649376b13b87878a85dd002344115018e1ff8`. PR remains draft/unmerged and branch reconciliation has not been performed.
- No production deployment, provider activation, database connection, merge or production image publication.


## Batch 1–3 implementation close-out — 2026-12-15 16:10 UTC+1

This entry supersedes older status statements above about the latest integration head, witness implementation and exact-head CI.

- Integration branch: integration/dii-batches-1-3.
- Exact current head: fe62c11af0b29681ca4799bd8660719afeef8602.
- Exact-head Verification Platform CI run #49585022905 completed successfully with all 12 jobs passing: Identity Core/PostgreSQL integration, service tests/typecheck, SDK build/tests and typechecks, CLI tests, container/Compose, x86_64/aarch64 seccomp, secret/dependency/SBOM, MTS isolated runtime and the production-release gate.
- Portable runtime now composes the HTTPS audit-witness adapter and trusted Ed25519 checkpoint verifier, requires an independently operated witness to attest durable storage, tenant isolation and atomic compare-and-set at startup and health check, and passes the verifier into the credential service. Missing or non-durable witness readiness fails closed; no process-local fallback.
- Production native IdP composition requires durable OIDC state and token-revocation operations for both first-party and delegated production profiles.
- The current branch contains the mainline PR #251/#252 production image security contents; Dockerfile and image publisher workflow were compared with main and are identical. Mainline account-security guarantees and explicit delegated recovery-code capability are also present.
- The witness unit test was moved to portable-audit-checkpoint-witness-service.test.mjs because main deliberately reverted the earlier test path. CI passed after this rename.
- PR #254 body now records the exact head, green run and remaining integration/launch boundaries.

### Status distinction

The DII batches 1–3 code implementation and exact-head CI are complete. This is not a production launch qualification: no portable authority provider or independently operated durable witness has been selected or live-qualified, and no authenticated external storage-mode matrix has been run. WebAuthn assertion verification and counter policy are implemented; authenticator attestation/enrollment/replacement and multi-instance counter qualification remain live integration requirements where the chosen launch profile requires them.

PR #254 was merged into `main` on 2026-12-15 as squash commit `0540fc1d7d8240f56b1b37e7dcfa65874a1665f5`, after the DII integration branch was reconciled with current main using merge commit `304c962ab28a6ecfac19fcbe72f81268fbfbbc0a`. The final PR head passed both 12-job Verification Platform CI runs and all five DII qualification workflows. The 61-file PR diff contained DII implementation, tests and DII documentation; the DII/MTS consolidation document was excluded. No MTS source, configuration, deployment or routing files were changed. This merge completes the DII batches 1–3 code integration; it does not mean production has launched. The later live launch recheck below is authoritative for production state.

## 2026-12-15 — DII integration and live launch recheck

- DII implementation branch `integration/dii-batches-1-3` was reconciled with current `main` by merge commit `304c962ab28a6ecfac19fcbe72f81268fbfbbc0a`. The merge commit preserves current main as its first parent and the reviewed DII implementation as its second parent; no force-push was used.
- The integration retains the 61 DII implementation, test and DII documentation changes. The DII/MTS consolidation document was deliberately excluded. No MTS source, configuration, deployment or routing files were changed.
- Exact integration-commit Verification Platform CI runs `49658157098` (pull request) and `49658143956` (push) both completed with all 12 jobs successful. DII signer Worker bundle validation (`49658157132`), production provider configuration validation (`49658157125`), DII provider/VPC script qualification (`49658157076`), production image build qualification (`49658157112`) and synthetic runtime smoke (`49658157090`) also passed. The publisher's production `publish` job was skipped in PR validation as designed. These checks do not publish or deploy a production image and do not qualify live customer-owned providers.
- Read-only production inspection found the dedicated DII EC2 host running and online in SSM. The immutable image digest `sha256:f3ef67ec3ae2fde046b74b14854a77f1d52abade3fe534354178daa5af1792c3` is present locally and in ECR; its ECR scan completed with no findings reported.
- The DII runtime is not deployed: no DII containers are present, the DII service is inactive, and `/etc/metadusk-dii/identity.env` is absent. The DII tunnel connector service is inactive and Cloudflare reports `metadusk-dii-production-vpc` as inactive with no connections. The delegated-production provider-config secret expected by `apps/identity-core/deploy/DII-PRODUCTION.md` is absent.
- Therefore DII is not yet live. Do not treat a green build, a scanned image or a running EC2 host as a production launch. The remaining work is the selected launch profile's real provider/storage configuration and qualification, immutable production image publication, DII runtime activation, dedicated tunnel health, DII-only route cutover and end-to-end synthetic acceptance. Keep every production step behind its documented release gate.
- No container or tunnel was started, no provider/customer database was activated, no Cloudflare route was changed, and no live identity was processed during this recheck. **Correction:** production image publication had already completed earlier on 2026-12-15; see the authoritative release record immediately below.


## 2026-12-15 — correction: production image publication already completed

This entry supersedes any earlier roadmap statement that DII production image publication, release ID entry or `PUBLISH-DII-PRODUCTION-IMAGE` approval is still outstanding.

- Owner authorization was already supplied for the explicit workflow approval value `PUBLISH-DII-PRODUCTION-IMAGE`.
- Production release ID: `dii-ga-2026-12-15-03`.
- Immutable ECR tag: `release-dii-ga-2026-12-15-03`.
- Source commit: `fb242bd06e6a7ed47ddd18bcc892db82c2a546ec` (PR #252, “Harden DII production image security and ECR scan gate”).
- Production publisher workflow [run #49541385112](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/actions/runs/49541385112) was manually dispatched on `main` and completed successfully. Both `qualify` and `publish` jobs passed. The publish job validated the release ID, assumed the dedicated DII artifact-publisher role through OIDC, published the immutable image to the dedicated ECR repository and enforced the ECR vulnerability scan gate.
- Published image digest: `sha256:f3ef67ec3ae2fde046b74b14854a77f1d52abade3fe534354178daa5af1792c3`.
- Live ECR verification confirms the immutable tag exists in `metadusk/dii-production` in `eu-north-1`, with the exact digest above. ECR scan status is `COMPLETE`, with zero reported findings.
- This was completed work. Do not ask the owner to repeat the release-ID entry or publish approval, and do not list image publication itself as an outstanding gate.
- **Artifact provenance distinction:** the already-published image was built from `fb242bd`. The later DII batches 1–3 integration was merged into `main` as `0540fc1d7d8240f56b1b37e7dcfa65874a1665f5`. Before activating the runtime, verify whether the selected launch candidate must include that later merged code. If so, treat it as a new artifact-provenance decision, not as evidence that the original release approval/publication never happened. Do not republish or deploy without the appropriate release/change authorization.
- The image publication and scan do not mean the DII runtime, dedicated tunnel or production identity authority is active. Those are separate deployment and live-qualification states. No MTS resource was changed.

## 2026-12-15 — DII-only inventory correction (latest read-only recheck)

This entry supersedes broad statements in the earlier live recheck where they incorrectly generalized the dedicated-host inspection to every DII runtime. It is DII-only; no MTS resources were queried or changed.

- **Dedicated DII host:** EC2 `i-0886162025ac685f4` is running at `10.82.7.98`; SSM reports Online. Its Docker inventory is empty. `/etc/metadusk-dii/image.env` exists, but `identity.env` does not. The host's `cloudflared-dii.service` is installed but inactive.
- **Existing DII workloads on the legacy shared host:** a DII-filtered read-only container inventory found healthy running containers `metadusk-dii-identity-main-33bcd72`, `metadusk-dii-identity-launch-candidate`, `metadusk-dii-identity-release-1fc46f5`, `metadusk-dii-identity-release-b0aab80`, and the DII email-egress container. The `main` and `launch-candidate` containers use `metadusk-identity-first-party:staging-main-33bcd72`; the two `release-*` containers use older December 8 image commits. These workloads were omitted from the prior dedicated-host-only check, so the statement “no DII application container is running” was too broad.
- The DII containers on the legacy shared host have no published Docker host ports. A host-local request to port 8788 returned HTTP 000. Their healthy Docker status is not, by itself, proof that the public DII VPC Service reaches a healthy origin.
- **Cloudflare tunnels:** `metadusk-identity-vpc` is healthy with eight connections; `metadusk-dii-production-vpc` remains inactive with zero connections. The shared Worker still exposes the `DII_BACKEND` VPC binding. The available read-only API view did not disclose the VPC Service's actual target, so the live DII origin mapping is not claimed verified.
- **Published image:** ECR contains immutable release tags `release-dii-ga-2026-12-15-01`, `-02` and `-03`; `-03` is digest `sha256:f3ef67ec3ae2fde046b74b14854a77f1d52abade3fe534354178daa5af1792c3` and its scan completed with zero findings. The recorded source is `fb242bd06e6a7ed47ddd18bcc892db82c2a546ec`. DII PR #254 was subsequently merged as `0540fc1d7d8240f56b1b37e7dcfa65874a1665f5`; no ECR release tag in the current inventory is evidenced as built from that later merged SHA. Thus image publication is complete, but final merged-release artifact provenance is not yet established.
- **Configuration inventory:** Secrets Manager contains the dedicated tunnel-token secret `metadusk/dii/production/cloudflare-tunnel-token`; the canonical delegated provider-config secret `metadusk/dii/production/provider-config` was not present. SSM Parameter Store returned no parameters under `/metadusk/dii/production`. Runtime environment values in the legacy-host DII containers were deliberately not read; this inventory therefore does not claim that all provider configuration is absent.
- **Corrected disposition:** EC2/SSM host provisioning and production image publication/scan are complete. DII application containers do exist and are healthy on the legacy shared host, but they are older/staging-labelled workloads and their public route is not proven. The dedicated host is prepared only partially (`image.env` present; no app container or active tunnel connector). The dedicated tunnel cutover and final merged-release image provenance remain unverified. Do not ask the owner to repeat the already-completed image publication/approval. Continue with DII-only route/runtime verification and the selected launch profile's non-secret provider readiness evidence.

No production container was started, no tunnel was activated, no route or provider configuration was changed, no secret value was read, and no live identity was processed during this recheck.

## 2026-12-15 — first-party production resource reconciliation (DII only)

This entry supersedes any earlier suggestion that first-party DII KMS resources are missing. It does not inspect or change MTS resources.

### Confirmed completed resources
- AWS account `661406600284`, region `eu-north-1`: first-party DII Ed25519 active key `970d63ca-900f-444e-a32e-054533811195` and next/verification key `5cda247f-a56c-40e4-bcdf-e071b0742d45` both exist, are enabled, and carry `metadusk:tenant-id=metadusk-first-party`, `metadusk:key-namespace=dii-production`, and `metadusk:purpose=identity-signing`.
- Dedicated role `MetaduskDIIProductionFirstPartyKmsSigningRole` exists. Its web-identity trust is restricted to the production DII issuer, audience `sts.amazonaws.com`, and subject `metadusk-dii-identity`. Its inline policy grants key metadata/public-key inspection and Ed25519 signing only on those two first-party DII keys.
- AWS OIDC provider `dii-aws-oidc-prod.trademate.cfd/aws-email-oidc` exists with client ID `sts.amazonaws.com`.
- Secrets Manager contains `metadusk/dii/production/cloudflare-tunnel-token`.
- The dedicated DII tunnel `metadusk-dii-production-vpc` has a remotely managed ingress configuration for both `dii-aws-oidc-prod.trademate.cfd` and `dii-aws-oidc-token.trademate.cfd` to `http://10.82.7.98:8788`, followed by catch-all 404. WARP routing is disabled. This is configuration evidence only; the tunnel currently remains inactive with zero connections.
- The dedicated DII host `i-0886162025ac685f4` is running and SSM Online. Its DII directory contains `certs/rds-global-bundle.pem` and root-only `image.env`.

### Remaining first-party launch blockers (not missing KMS resources)
- No DII/identity RDS instance exists in the account inventory, and no customer-owned PostgreSQL endpoint, runtime credential, CA/SAN pairing, migration ledger or RLS evidence is configured in the dedicated host. The existing RDS CA bundle alone is not a database connection.
- The dedicated host has neither `first-party.env` nor `identity.env`; it has no DII application container, no listener on 8788/8789, and `metadusk-dii.service` and `cloudflared-dii.service` are inactive.
- The standalone first-party portable-credential profile is not production-qualified. Its approved architecture requires a separately operated durable state authority for challenge single-use, credential status/revocation, recovery/key rotation, OIDC state where enabled, audit receipts, and independently witnessed append-only audit checkpoints. The memory-backed preview is explicitly disallowed for production. No deployed DII portable state-authority/witness endpoint or corresponding protected runtime configuration was found in the DII inventory.
- The first-party email relay issuer binding is currently `https://metadusk-identity.metadusk.workers.dev/aws-email-oidc`, while the first-party AWS OIDC provider/role trust and dedicated tunnel ingress use `https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc`. These issuers are not aligned. Do not change the relay binding until the dedicated DII origin is serving the expected discovery/JWKS and token endpoints; then align and qualify issuer, audience, subject and Access protection together.
- The shared gateway's DII VPC Service still targets `172.22.0.10:8788` through the existing shared tunnel. The DII-specific cutover helper is designed to update only DII VPC Service `01a24093-3777-7cd0-9dc0-e818b99174e2`, but it correctly refuses to run until the dedicated tunnel and origin readiness endpoint are healthy. No VPC service or Worker binding was changed.
- The immutable production image already published as `release-dii-ga-2026-12-15-03` remains valid evidence of a completed publication and scan. Its source is `fb242bd06e6a7ed47ddd18bcc892db82c2a546ec`, not the later merged DII implementation commit `0540fc1d7d8240f56b1b37e7dcfa65874a1665f5`. A final merged-source image has not been evidenced. Do not repeat the previous release approval; a new release artifact must use its own release ID and the publisher workflow's explicit approval input.
- Live first-party qualification, controlled recovery/restore exercise, and independent security/privacy review remain unproven. The qualification harness requires a real database and working workload OIDC/KMS/email providers; the portable standalone harness requires a real external authority and independent witness. Unit tests do not substitute for those live checks.

### Correct launch disposition
The production signing keys, first-party KMS role, AWS OIDC registration, tunnel credential, and dedicated tunnel ingress configuration are present. They must not be recreated. The production application is not ready to start because neither approved launch mode currently has its required durable authority configured and qualified. Do not deploy the memory-backed preview or route customer traffic to the older staging-labelled containers. Continue DII-only by resolving the owner-selected authority/storage mode and its live evidence, then publish the final merged-source image, deploy on the dedicated host, qualify the issuer/relay, activate the dedicated tunnel, and perform the DII-only VPC service cutover. Keep the MTS VPC service, Worker binding, routes, host and configuration untouched.

The latest Verification Platform CI run on roadmap correction commit `dec84a773966d3fa15b4e6707184e55cb7130437` passed the DII Identity Core tests and DII self-hosted container build/Compose validation. The overall repository workflow was not green because a non-DII job failed; no work on that job is included in this DII-only scope.

No production runtime, secret value, KMS key, IAM policy, Worker, tunnel, VPC service, customer database or live identity was changed during this recheck.


## 2026-12-18 — approved phased-release sequencing amendment (pending merge)

**Decision status:** Project owner approved Option B on 2026-12-18. This section records the approved release-sequencing change for governance review. It does not authorize production deployment or infrastructure changes.

### Superseding release-sequencing decision

The prior owner-approved requirement that all six DII storage/identity-authority profiles be selectable and qualified before any release is superseded **only as to release sequencing**, subject to this amendment being reviewed and merged:

- DII may release an individual profile before the other five profiles, but only after that exact profile independently passes all 18 required conformance checks with real, profile-specific execution evidence and independently verified evidence provenance.
- All applicable security, privacy, abuse-control, tenant-isolation, signing/key-rotation, operational readiness, dedicated DII origin/tunnel health, and end-to-end synthetic gates remain mandatory.
- Unqualified profiles remain unavailable. Evidence may not be borrowed across storage modes or authority profiles. Unit tests, CI success, configuration flags, hand-authored evidence, or synthetic fixtures do not by themselves qualify a profile.
- The requirement for all six profiles remains in force before claiming full DII launch, full six-profile availability, or parity across all storage modes.
- This sequencing change introduces no new paid infrastructure and does not relax the $0/month incremental-cost objective.

### Release order

The initial qualification order is:

1. **Customer-owned database × delegated authority** — first qualification candidate. This is a candidate for implementation and evidence collection, not a declaration of readiness.
2. Customer-owned database × first-party authority — after credential-free MAS registration and concrete trusted transport/runtime integration are complete.
3. Metadusk MIS × delegated authority — after the real MIS adapter and profile-specific runner pass.
4. Metadusk MIS × first-party authority — after the real MIS adapter and first-party authority pass.
5. Standalone × delegated authority — after standalone durable semantics and profile-specific conformance are proven without a hidden or unapproved state store.
6. Standalone × first-party authority — last, because its durable-state architecture remains unresolved under the approved no-database/no-unapproved-store constraints.

The order is a work-priority sequence, not permission to skip dependencies or release a profile before it passes every gate. If evidence shows another profile can qualify earlier without weakening any constraint, the owner may revise the order through a recorded decision.

### Boundaries preserved

- DII Identity Core remains database-free.
- MAS remains the credential authority; DII must not receive or persist password verifiers, passkeys, MFA factors, sessions, or authentication tokens.
- MIS remains storage/protocol metadata only and does not become an IAM/IdP, credential vault, verification engine, or signing authority.
- MTS remains separate and transient; shared Workers, bindings, tunnels, routes, and runtime must not be changed to force DII release.
- Standalone may not use process memory, hidden databases, KV, Durable Objects, R2, caches, or unapproved external state authorities to simulate durability.
- Customer-owned database mode uses the customer's approved database and does not provision a Metadusk-owned customer database.
- No paid service, upgrade, paid fallback, production deployment, route change, secret/key creation, or production data migration is authorized by this sequencing decision.

### Approval and effective control

- Project owner decision: **APPROVED — phased release sequencing**
- Approval date: **2026-12-18**
- Approval record: DII PR #287, decision proposal document
- First qualification candidate: **customer-owned database × delegated authority**
- Production release authorization: **Not granted**

This amendment is pending review and merge. Until it is merged to the authoritative branch, the current main-branch launch contract remains the effective repository policy. No profile is presently declared production-qualified by this amendment.


## Owner-approved post-launch assurance reclassification — 2026-12-26

The following external assessments and formal approvals are **post-launch obligations**, not pre-launch blockers: independent security assessment and signed report; privacy/legal and jurisdictional review, DPIA/TIA and formal approvals; provider/vendor owner assurance and sign-offs; formal operational and recovery approvals including RTO/RPO; independent State Authority operational assessment; and independent tenant-isolation assessment. Track each as outstanding until actually completed; this reclassification is not a waiver or a claim of approval.

Before launch, continue repository-side engineering, internal regression/CI checks, and minimum safeguards needed for safe operation. In particular, continue internal logging/data-persistence engineering and evidence gathering for NP-01; this does not require changing production retention, encryption, Cloudflare observability, AWS logging, routes, or infrastructure without separate authorization. Any control necessary to prevent unsafe production operation remains an engineering release requirement.

This owner direction supersedes older roadmap passages that place the listed independent assessments or formal approvals in the pre-launch critical path. It does not authorize production deployment, image publication, infrastructure/configuration changes, migrations, secret/key changes, route/traffic changes, provider activation, or live identity processing.
