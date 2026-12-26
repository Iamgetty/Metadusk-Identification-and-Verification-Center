# DII Production Acceptance Pack

**Prepared:** 2026-12-26  
**Status:** PREPARED — NOT AN APPROVAL OR RELEASE AUTHORIZATION  
**Repository baseline:** `main` at `37e102a819c7a27ce35c3bd38c60b590411355d0`  
**Scope:** Metadusk Digital Identity Infrastructure (DII) only

## 1. Purpose and decision boundary

This pack gives independent assessors and accountable internal owners one controlled place to define scope, collect evidence, record findings and sign release-specific decisions.

It is an evidence-management and acceptance template. Creating or completing this document does not itself:
- commission an independent assessor or constitute an independent security assessment;
- provide legal advice, determine lawful bases, approve a DPIA/TIA or execute a DPA;
- qualify a provider, prove deployed configuration, or authorize a provider to process production data;
- prove operational recovery, approve RTO/RPO, or authorize a production deployment;
- authorize infrastructure, secret, key, database, route, traffic, provider or production-state changes.

**Decision rule:** no gate is complete based solely on documentation, source inspection, synthetic tests, CI, or read-only configuration inspection. Each gate needs evidence appropriate to its acceptance criteria and an attributable approval from the person authorized to give it.

DII and MTS are separate products with separate release and acceptance decisions. This pack covers DII only. It does not approve, assess, activate or change MTS.

## 2. DII system boundary and trust model

The acceptance scope must preserve these boundaries:

- DII is a first-party identity provider and identity authority in its first-party mode. It owns identity records/lifecycle, proofing decisions, organisation relationships and authorization policy.
- MAS is an independent authentication product/service. MAS owns authentication credentials and verifiers, authenticators, MFA/recovery, authentication sessions and revocation, access/refresh token issuance, signing keys and JWKS. DII consumes MAS-authenticated principals and verified authentication context through an explicit, versioned, authenticated integration.
- DII must not store MAS passwords, password verifiers, MFA seeds, recovery secrets, refresh tokens or MAS signing keys.
- Delegated customer identity is a distinct authority model. A customer remains authoritative for its delegated identities and associated credentials/session lifecycle. Optional external OIDC federation is not a prerequisite for first-party DII.
- DII is database-free at its core. The customer storage choices are standalone, customer-owned database, or optional MIS. The optional State Authority is a separate technical arrangement, not a fourth customer storage choice or a universal dependency.
- TradeMate is a delegated customer integration after DII launch, not a prerequisite or part of this initial DII acceptance scope.
- Do not assume a provider, tenant, jurisdiction, data category, retention policy or production profile is approved merely because an adapter or configuration field exists.

Assessors must test the applicable first-party and delegated profiles separately and identify which profile the exact release candidate actually enables.

## 3. Release scope lock — complete before assessment

No assessment or approval may be generalized to a different release, image, configuration, provider, tenant profile or jurisdiction.

| Scope field | Required value / evidence | Status |
|---|---|---|
| Assessment target source SHA | Exact immutable commit | **OPEN** |
| Release image digest | Immutable registry digest and build record | **OPEN** |
| Signed provenance / attestation | Verifiable subject, builder identity, source/materials and signature | **OPEN** |
| SBOM | Exact image digest association and review | **OPEN** |
| CI evidence | Exact commit and workflow run links | Partial — see §4 |
| Runtime profile | First-party or delegated; exact configuration revision | **OPEN** |
| Storage mode | Standalone, customer-owned or MIS, with runtime-derived evidence | **OPEN** |
| MAS integration contract | Version, issuer/trust configuration reference, audience/tenant binding and verification rules | **OPEN** |
| Provider inventory | Exact provider, product, region, version, owner and contract | **OPEN** |
| Jurisdictions / data subjects | Explicit countries and categories in scope | **OPEN** |
| Deployed configuration snapshot | Redacted, timestamped, read-only evidence | **OPEN** |
| Assessment window and rules of engagement | Signed by assessor and service owner | **OPEN** |

The repository baseline recorded above is a documentation baseline only. It is not asserted to be the deployed image or the final production candidate. The previously inspected image tag `release-dii-prod-bc5c40a7-20261225` and digest `sha256:7f9b2e9894698e7e73dc28f1a046b0435561a492b667e4caaa0adebb2d82309d` are historical inspection evidence, not a release approval. The active runtime was previously observed using a staging-labelled image; revalidate the current deployed version before locking assessment scope.

## 4. Existing engineering evidence (not external acceptance)

The following evidence was recorded during repository and read-only control-plane work. Reconfirm it against the locked candidate and current deployed configuration before relying on it.

### 4.1 Repository and CI

- PR #511: caught HTTP exception messages use fixed generic response text; merged after required checks passed.
- PR #512: State Authority failure diagnostics use an explicit safe-code allowlist; merged after required checks passed.
- PR #513: rejected email-relay response streams are cancelled; tests assert generic failure and diagnostic redaction; merged after required checks passed.
- PR #514: runtime capability discovery documentation aligned with runtime-derived storage/authority resolution; merged after required checks passed.
- Post-merge workflow run [51944388605](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/actions/runs/51944388605) completed with 12/12 jobs successful on the then-current merge commit. This establishes repository CI only.
- The runtime capability document reports schema version 1.1.0 and 18 capability families. Availability means runtime wiring only; assurance remains unverified and overall qualification remains not-qualified until mode/profile conformance and production evidence exist.
- The DII production-image publisher qualification previously passed its qualify stage while publish was skipped. Qualification is not deployment.

### 4.2 Application telemetry and error boundaries

- HTTP request telemetry source was reviewed as a five-field allowlist: generated request ID, method, status code, bounded duration and fixed event. It excludes path/query, headers, IP, user agent, body, identity claims and tokens.
- DII Worker telemetry and AWS Lambda handler source were reviewed for bounded diagnostics and absence of direct application logging in the reviewed Lambda handlers.
- Regression tests cover synthetic secrets/diagnostics in selected error and telemetry paths.
- These source-level controls do not establish what deployed Cloudflare, AWS, host, proxy, crash, support or third-party systems persist or who can access those records.

### 4.3 Read-only runtime and State Authority observations

Previously observed, subject to fresh read-only confirmation:
- DII EC2 instance `i-0ecdbd413082e2c08` was running, SSM online, private address `10.80.1.64`, with the DII app container healthy and liveness/readiness returning HTTP 200.
- The dedicated DII tunnel and DII edge Worker were active in the inspected topology.
- State Authority audit-witness Lambda and its API route were present; a bearer-token check was implemented in the handler.
- The active audit-witness DynamoDB table had PITR enabled; the audit checkpoint S3 bucket was versioned, encrypted, blocked from public access, HTTPS-only and configured with Object Lock COMPLIANCE. The inspected genesis checkpoint matched between DynamoDB and S3 and its Ed25519 signature verified.
- This is a genesis consistency observation, not proof of ongoing monotonic append-only operation, rollback/fork resistance, authenticated live witness operation or successful restore.

### 4.4 Outstanding telemetry privacy qualification

Previously inspected DII-related Cloudflare Workers had persisted logs and traces enabled with 100% sampling; query-string redaction was disabled on four of five inspected Workers. Two DII Lambda log groups had no retention expiry and no customer-managed KMS key association. These observations require current, field-level review.

**NP-01 remains OPEN.** No blanket instruction to delete logs, change retention, disable traces or alter logging is given by this pack. A privacy/security owner must first assess incident-response needs, legal holds, data categories, access, retention and applicable obligations, then authorize any exact change. Do not retrieve secret values or expose sensitive log contents in this pack.

## 5. Workstream A — Independent security assessment

**Status: NOT ACCEPTED.** No signed independent report is evidenced by this pack.

### Assessor appointment and independence

Record:
- assessor legal entity and named lead;
- qualifications and relevant identity/IAM, cryptography and cloud-security experience;
- independence and conflict-of-interest declaration;
- confidentiality, data-processing and evidence-handling terms;
- scope, exclusions, assessment dates and methodology;
- authorized access level and explicit prohibition on unapproved production scanning, exploitation, load testing or state-changing tests.

### Minimum assessment scope

1. Identity lifecycle, proofing decisions, account recovery and organization/tenant boundaries.
2. Authorization policy, privilege escalation, cross-tenant access and delegated authority boundaries.
3. MAS integration: confirm each authenticated identity is associated with the correct issuing service and tenant; reject stale or repeated requests; apply revocation; and fail safely during cryptographic changes.
4. Authentication/session/MFA/recovery ownership separation; confirm DII does not acquire MAS-owned secrets or token custody.
5. OAuth/OIDC and optional federation paths actually enabled in the locked candidate.
6. Signing and verification boundaries, key custody, algorithm/parameter validation, rotation, compromise response and trust-root changes.
7. State Authority integrity, authenticated witness, monotonic checkpoint behavior, concurrency, invalid signatures, rollback/fork resistance and restore.
8. Provider adapters, rate limiting, email relay, idempotency, timeouts, retries and fail-closed behavior.
9. Supply chain, CI permissions, dependency integrity, image provenance, container/runtime hardening and release gates.
10. Cloudflare/AWS IAM, network/origin boundaries, secret references, logging, tracing, monitoring and operator access.
11. Privacy leakage through API errors, logs, traces, metrics, support tooling, crash dumps and provider responses.
12. Recovery, incident response, revocation recovery, key compromise, provider outage and rollback/forward-fix procedures.

### Required assessor deliverables

- signed scope and independence declaration;
- exact target manifest (SHA, image digest, SBOM, config revisions and test environment);
- methodology and limitations;
- severity-graded findings register with reproducible evidence;
- exploitability and impact analysis;
- remediation owner and due date for each finding;
- independent retest evidence;
- signed final report and explicit proceed / proceed-with-conditions / do-not-proceed recommendation.

**Acceptance rule:** no unresolved Critical or High findings. Any residual Moderate finding requires a named risk owner, written rationale, compensating controls, expiry/review date and explicit acceptance. The assessor's report is not itself deployment authorization.

## 6. Workstream B — Privacy and legal acceptance

**Status: NOT ACCEPTED.** No completed, attributable privacy/legal approval is evidenced here.

### Data inventory and flow register

For each data category, record purpose, source, authority/controller, recipient/processor, storage location, transfer path, retention/deletion rule, access roles and evidence:
- identity attributes and identifiers;
- proofing decisions, evidence metadata and any raw evidence (state explicitly whether excluded or processed by an external provider);
- organization and tenant relationships;
- authentication assertions and authorization context received from MAS;
- session/revocation references and security events;
- public keys, key metadata and cryptographic verification artifacts;
- email address, message purpose, delivery metadata and provider message identifiers;
- application logs, traces, metrics, audit records, backups and support records.

Never place raw credentials, private keys, tokens, identity documents, biometric samples, production secrets or unredacted customer records in this register.

### Required privacy/legal review

- Identify controller, processor, joint-controller and subprocessor roles for each purpose and processing path.
- Identify data subjects, customer/provider establishments, storage locations, support-access locations and every transfer jurisdiction.
- Determine lawful basis and any additional conditions for sensitive/biometric data with qualified counsel/privacy leadership.
- Assess necessity, proportionality, minimization, purpose limitation, transparency, rights handling, deletion, retention and exceptions.
- Complete DPIA screening and a DPIA where required; complete transfer impact assessment and transfer safeguards where applicable.
- Review executed DPAs, provider terms, subprocessors, breach notification, audit rights, government-access process, deletion/backup expiry and exit assistance.
- Qualify deployed retention and access across Cloudflare logs/traces, AWS CloudWatch, host/system logs, reverse proxies, monitoring/APM, crash dumps, backups, provider consoles and support tooling.
- Confirm data-subject request, correction, export, deletion, objection and incident/breach workflows and accountable owners.
- Record country/product/provider/purpose-specific limitations. Do not make a blanket global compliance claim.

### Required signed output

A release-specific privacy/legal decision naming the legal entity, accountable approver, reviewed data map, countries, purposes, providers, data categories, retention schedule, DPAs, DPIA/TIA status, conditions/exceptions and approval date.

## 7. Workstream C — Provider and integration qualification

**Status: NOT ACCEPTED.** Provider adapters and source configuration are not proof of real-provider qualification.

Create one row per provider/service actually used by the locked DII profile:

| Provider/service | Exact product/region/version | Purpose/data | Technical owner | Contract/DPA | Assurance reviewed | Integration evidence | Decision |
|---|---|---|---|---|---|---|---|
| MAS authentication service | TBD | Authenticated principal/context | TBD | TBD | TBD | Versioned contract and negative tests | OPEN |
| DII signing / key service | TBD | DII signing operations | TBD | TBD | TBD | Key custody, vectors, rotation/revocation | OPEN |
| State Authority / witness | TBD or N/A | Integrity checkpoint/witness | TBD | TBD | TBD | Authenticated append, monotonicity, recovery | OPEN |
| Customer identity authority (delegated profile only) | Per customer | Customer-owned identity/authentication | Customer owner | Customer terms | TBD | OIDC/authority conformance | Profile-specific |
| Customer metadata / storage (if selected) | Per customer | Customer-owned durable state | Customer owner | Customer terms | TBD | Isolation, durability, replay/revocation | Profile-specific |
| MIS (if selected) | Exact MIS release | Optional storage/metadata | MIS owner | TBD | TBD | MIS release qualification | Profile-specific |
| Email relay/provider (if enabled) | Exact relay and provider version | Transactional email | TBD | TBD | TBD | Authenticated synthetic end-to-end test | OPEN |
| Rate limiter (if enabled) | Exact implementation | Abuse/replay throttling | TBD | TBD | TBD | Atomicity, multi-instance, outage tests | OPEN |

For each applicable provider:
- capture product/service, region, version, owner, support route and contract identifiers;
- review current assurance reports/certifications and their scope/expiry;
- review subprocessors, data location, support access, retention/deletion and incident notification;
- verify least-privilege identity and secret references without retrieving secret values;
- run only approved synthetic integration tests in an authorized environment;
- test invalid credentials/assertions, wrong issuer/audience/tenant, replay, revocation, outage, timeout, retry and idempotency;
- record limitations and compensating controls;
- obtain signed provider-owner and DII-owner qualification.

A provider remains **NOT QUALIFIED** if evidence requires a prohibited production mutation or cannot be established from authorized evidence. Do not procure or activate paid providers or services under this pack.

## 8. Workstream D — Operations, resilience and State Authority

**Status: NOT ACCEPTED.** Runbooks and source-level recovery logic are not proof of operational readiness.

### Named ownership

Record primary and deputy for:
- DII service operations and release management;
- security incident response;
- privacy/legal and data-subject requests;
- MAS authentication/key operations;
- each provider and customer-owned authority;
- State Authority checkpoint/witness operation;
- backup/restore and disaster recovery;
- customer communications and escalation.

### Required operational decisions and exercises

1. Approve service objectives, SLOs, alert thresholds, paging coverage, escalation paths and stop conditions.
2. Approve RTO/RPO and acceptable data-loss windows separately for identity lifecycle, organization/tenant state, authorization policy, OAuth/OIDC state, revocation state, signing trust and audit checkpoints.
3. Demonstrate monitored backup/checkpoint creation, integrity validation, access control and retention.
4. Conduct an isolated restore rehearsal from a known-good point; measure actual RTO/RPO and verify integrity before serving traffic.
5. Demonstrate revocation recovery and fail-closed behavior when revocation history or authority state is unavailable.
6. Demonstrate State Authority authenticated witness operation, strictly monotonic checkpoint advancement, concurrent writer handling, invalid-signature rejection, stale checkpoint rejection, rollback/fork detection and recovery from a known-good checkpoint.
7. Exercise key rotation, key revocation and compromise response without exporting private key material.
8. Exercise provider outage, rate-limit degradation, email relay failure, dependency timeout and recovery.
9. Exercise incident response for credential/token exposure, tenant isolation failure, suspected unauthorized access, sensitive-data persistence and provider compromise.
10. Approve release, rollback/forward-fix, emergency change, evidence preservation and customer notification procedures.

Production restore, failover, traffic, key, provider, retention or infrastructure changes require separate explicit authorization. A rehearsal in an isolated environment must not mutate production.

## 9. Workstream E — Release and deployment authorization

After A–D are accepted, the release owner must assemble a final manifest with:
- exact source SHA, image digest, provenance, SBOM and CI results;
- exact runtime profile, storage mode, provider versions and redacted configuration evidence;
- signed security, privacy/legal, provider and operational decisions;
- open risks, accepted exceptions, expiry dates and remediation owners;
- rollback/forward-fix plan and monitoring/stop conditions;
- explicit production deployment authorization.

Deployment authorization and activation authorization are distinct. Approval to deploy does not automatically authorize enabling a provider, tenant, jurisdiction, feature, route, email sender, verification path or customer workload. Record each required activation decision separately.

## 10. Approval register

All entries start blank. Signatures must identify the approver, authority, scope, decision, conditions, date and evidence references.

| Gate | Required accountable approver | Decision | Name / role | Date | Evidence / signature |
|---|---|---|---|---|---|
| Independent security assessment | Independent assessor + DII security risk owner | PENDING |  |  |  |
| Privacy/legal and data protection | Authorized privacy/legal owner / DPO as applicable | PENDING |  |  |  |
| Provider qualification | Each provider owner + DII service owner | PENDING |  |  |  |
| State Authority integrity/recovery | State Authority operator + independent reviewer | PENDING |  |  |  |
| Operations and disaster recovery | DII operations owner | PENDING |  |  |  |
| Release candidate integrity | Release/security owner | PENDING |  |  |  |
| Production deployment | Authorized accountable executive/change authority | NOT AUTHORIZED |  |  |  |
| Provider/tenant/jurisdiction activation | Separate authorized owner for each scope | NOT AUTHORIZED |  |  |  |

## 11. Evidence handling and change control

- Use synthetic fixtures wherever possible. No real customer identity documents, biometric samples, passwords, recovery secrets, production tokens or private keys in assessment evidence.
- Use read-only production inspection by default. Record operator, timestamp, exact resource, query/action and redacted output.
- Never store secret values in GitHub issues, pull requests, this pack, CI logs or assessor reports.
- Preserve relevant evidence under an approved retention and legal-hold policy. Do not delete or shorten retention merely to satisfy a no-persistence objective without privacy, security and legal review.
- Every evidence item must have an identifier, owner, source, timestamp, scope/SHA, integrity reference, sensitivity classification and retention rule.
- Reopen affected gates whenever source SHA, image digest, runtime profile, provider, region, data flow, retention, signing trust or material configuration changes.
- Any production mutation requires its own explicit approval. This pack grants none.

## 12. Final acceptance decision

**Current overall status: NOT ACCEPTED / NOT AUTHORIZED FOR PRODUCTION DEPLOYMENT by this pack.**

The following external/operational decisions remain outstanding:
1. Independent security assessment and signed report for the exact locked DII candidate.
2. Privacy/legal approval for the exact purposes, data flows, providers and jurisdictions.
3. Provider-owner qualification and assurance evidence for every provider in the selected profile.
4. NP-01 deployed logging/tracing persistence, retention, access and field-level privacy qualification.
5. Approved RTO/RPO and demonstrated isolated restore, revocation recovery and incident exercises.
6. State Authority authenticated witness, monotonicity, negative-test, rollback/fork and restore evidence.
7. Signed release-specific production deployment authorization and any separate activation approvals.

This is the prepared acceptance framework. It must not be represented as proof that any of the above approvals has been obtained.

## 13. Close-out checklist

- [ ] Lock exact DII release source SHA, image digest, provenance, SBOM and configuration.
- [ ] Appoint independent assessor and approve rules of engagement.
- [ ] Complete independent assessment, remediate and independently retest findings.
- [ ] Complete data inventory, jurisdiction analysis, DPIA/TIA screening and provider legal terms.
- [ ] Complete NP-01 logging/tracing/retention/access qualification and approve any exact remediation.
- [ ] Complete provider register and obtain provider-owner sign-offs.
- [ ] Approve RTO/RPO and complete isolated restore, revocation and incident exercises.
- [ ] Complete State Authority integrity and recovery tests.
- [ ] Obtain all signed approvals in §10.
- [ ] Obtain separate written production deployment and required activation authorizations.
- [ ] Update the coordinating production-assurance issue with evidence references and decisions.
