# MTS Operational Acceptance and Recovery Runbook

## Purpose and boundary

This runbook defines the evidence required to accept, operate, recover and roll back the Metadusk Trust/Verification Service (MTS). It is an operational control document, not deployment authorization.

MTS remains a headless, stateless, no-persistence verification service. Persona is a backend provider and remains disabled unless the separate provider, country, product, privacy, legal, security and operational gates have been explicitly approved. Smile ID is excluded. TradeMate onboarding is post-launch and is not an MTS launch dependency.

**No action in this document authorizes production deployment, AWS or Cloudflare changes, DNS/tunnel/route changes, secret creation or rotation, provider activation, customer traffic, or a release.** Obtain explicit owner approval and follow the repository's existing protected change process before any such action.

## Current qualification posture

Treat these as separate evidence tracks; a green build is not proof of production readiness.

- **Batch 4 — verification engine:** provider-neutral runtime, Persona API-triggered Workflow adapter, Nigeria mapping, parser isolation and regression hardening already exist. Existing deterministic parser tests and internal security checks are pre-launch evidence. The independent third-party parser/security assessment is explicitly deferred to the post-launch assurance plan below; it is not represented as completed.
- **Batch 5 — country/product qualification:** the engineering cohort is NG, KE, ZA, GH, EG, UG, RW and SN. Cohort membership is not country approval. Persona activation requires complete, current country-specific mapping and partner-admin approval evidence, product/assurance coverage, and privacy/legal approval. Only the Nigeria field mapping is currently confirmed; never infer mappings for the other countries.
- **Batch 6 — operations:** the production artifact pipeline, hardened image/parser artifacts and infrastructure templates exist. Production host deployment/origin verification, protected tunnel configuration, restricted operator access, logging/retention qualification, recovery/rollback exercises and independent operational acceptance remain separate gates.

The Persona eight-country activation guard is proposed in PR #255. It must be reviewed and merged through normal safeguards before it can be treated as mainline enforcement. Do not bypass that process.

### Production verification execution boundary

The current production entrypoint forces `NODE_ENV=production`. In that mode, the verification request handler returns HTTP 503 with `verification_disabled_by_no_persistence_policy` before processing a verification request, even if provider/runtime configuration is present. Health and catalogue endpoints may still respond for safe staging/qualification purposes.

This is an intentional fail-closed boundary: the current process-local rate and concurrency controls do not provide fleet-wide quotas or durable replay prevention. Do not bypass it by changing environment variables or entrypoints. Functional production verification remains blocked until an explicitly reviewed design establishes adequate cross-instance abuse/replay controls consistent with the approved no-persistence requirement, and the owner separately approves activation.

### Fresh infrastructure evidence limitation — 2026-12-15

A current read-only AWS inspection attempt could not retrieve EC2, VPC, security-group, load-balancer, CloudFormation or Systems Manager inventory because the connected AWS principal is explicitly denied those read operations by an AWS Organizations service control policy. This is an access-control limitation, not evidence that the resources are absent or unchanged. Do not rely on historical AWS inventory as current production proof.

The current Cloudflare read-only Worker diagram confirms that the shared `metadusk-identity` gateway is deployed, but its MTS VPC service binding is represented only by an opaque service identifier. That diagram does not establish the AWS VPC, host, container or port behind the binding. Until authorized AWS read-only inspection and an approved Cloudflare service-target verification are available, production origin connectivity remains **UNVERIFIED** and the MTS launch remains on HOLD.

## Release acceptance evidence

Record evidence references, dates, owner and outcome for every item. Redact credentials, identity data and sensitive provider payloads.

### A. Build and artifact integrity

- [ ] Record the exact source commit and reviewed PR set.
- [ ] Confirm required CI checks passed on that exact commit; document unrelated repository-wide failures without suppressing or misattributing them.
- [ ] Confirm MTS typecheck, tests, no-persistence checks and isolated runtime qualification passed.
- [ ] Confirm production artifact validation passed, including Packer/plugin pinning, infrastructure-template validation, production-forced image build, embedded-secret scan and fail-closed assertions.
- [ ] Record image/AMI and artifact digests from the trusted build output; verify provenance before any release.
- [ ] Confirm no unreviewed source, dependency, workflow or infrastructure-template drift exists between the qualified commit and proposed release commit.

### B. Provider and country/product qualification

- [ ] Persona environment is explicitly identified as Sandbox or Production; never infer it from a key name alone.
- [ ] For each enabled country, record the exact Workflow ID/version, Inquiry Template, supported ID classes, field mappings, required evidence, product IDs and assurance levels.
- [ ] Verify each mapping against the provider dashboard/template schema and partner-approved documentation. Do not fabricate country mappings.
- [ ] Record current partner-admin approval evidence for each country, bound to the exact mapping/configuration digest.
- [ ] Confirm all required country coverage records are live, current, fully approved and resolve to the matching country adapter.
- [ ] Confirm privacy, legal, product and cross-border approvals for the exact country/product/assurance scope.
- [ ] Confirm the launch cohort is complete and consistent; reject partial country or product enablement.
- [ ] Confirm provider activation remains disabled until the separately approved release action.

### C. Security, privacy and operations

- [ ] Confirm the service remains stateless and no-persistence under the production entrypoint's enforced policy.
- [ ] Confirm verification handles remain encrypted, expiring and tenant-bound; keys are loaded only through the protected runtime mechanism and never appear in logs.
- [ ] Confirm logs exclude identity documents, raw provider payloads, credentials, verification handles and unnecessary personal data.
- [ ] Record log access roles, retention configuration, deletion behavior and evidence that operators cannot retrieve customer evidence through logs.
- [ ] Confirm least-privilege operator access, MFA/strong authentication, break-glass ownership, access review cadence and audit trail.
- [ ] Confirm monitoring covers service health, dependency/provider failures, latency, error rates, resource exhaustion and fail-closed state without logging sensitive payloads.
- [ ] Confirm alert ownership, escalation contacts and incident severity criteria are documented.
- [ ] Confirm backup/recovery assumptions are explicit. MTS application state is not backed up because the service must not persist verification state; recovery concerns immutable artifacts, approved configuration and infrastructure definitions only.

### D. Production connectivity and origin

- [ ] Verify the intended production host, network boundary, origin listener and service identity from an approved change record.
- [ ] Verify Cloudflare-to-origin routing and tunnel identity using authorized read-only evidence before any traffic switch.
- [ ] Verify protected tunnel credentials are present through secret metadata/health checks only; never print or copy secret values into evidence.
- [ ] Verify origin access is restricted to the intended ingress path and administrative access is separately controlled.
- [ ] Verify readiness remains fail-closed when provider qualification, required configuration, secrets or country coverage are missing.
- [ ] Verify health/readiness endpoints reveal no secrets, customer information or internal topology beyond the approved operational contract.

No production connectivity item is considered passed from a template, CI result, staging route or historical screenshot alone. Record fresh, timestamped evidence from the actual target environment after authorization.

## Incident response

### Trigger conditions

Treat any of the following as a security/availability incident: unexpected persistence of identity or provider data; tenant-boundary failure; plaintext secret exposure; an unapproved provider/country/product route becoming active; ambiguous or mismatched provider Inquiry results; fail-open behavior; unauthorized origin access; or loss of control over tunnel/operator credentials.

### Immediate containment

1. Declare the incident and record UTC start time, reporter, affected environment and known scope.
2. Stop new verification submissions through the approved traffic-control procedure. Do not improvise a route, DNS, Worker or tunnel change.
3. Keep verification fail-closed. Disable the affected provider adapter through the approved protected configuration/change path if that path is available and authorized.
4. Preserve minimal security-relevant metadata and immutable deployment/build references. Do not copy identity documents, raw provider responses, handles or secret values into tickets or logs.
5. Restrict access to the incident evidence and notify the designated security, privacy and service owners.
6. Assess possible personal-data exposure and follow the organization's approved legal/regulatory notification process; do not make notification decisions from this runbook alone.

### Investigation

- Establish the exact deployed commit, artifact digest, configuration version and environment.
- Determine whether the event is isolated to a tenant, country, product, provider, host or shared dependency.
- Review access/audit metadata and redacted error classifications; avoid collecting customer evidence as a debugging shortcut.
- Verify that no verification state or evidence was persisted unexpectedly.
- Record hypotheses separately from confirmed facts and preserve chain of custody for any evidence.

### Recovery and closure

- Recover only from a previously qualified immutable artifact and approved configuration.
- Re-run the relevant security, no-persistence, provider-contract and readiness checks before restoring traffic.
- Obtain explicit owner/security/privacy approval to resume service.
- Record root cause, impact, containment, recovery commit/artifact, approvals and follow-up controls. Close only after independent review of corrective evidence.

## Recovery and rollback exercise

Run this as a non-production simulation first. A production exercise requires a separate written change approval, maintenance/impact plan and named operator authorization.

- [ ] Select a known-good, immutable prior artifact and record its digest.
- [ ] Demonstrate that the service can be reconstructed from approved infrastructure definitions without copying runtime verification state.
- [ ] Demonstrate that missing/invalid configuration, missing country approvals, provider errors and unavailable dependencies leave readiness closed.
- [ ] Demonstrate rollback to the known-good artifact without enabling a provider or widening network access.
- [ ] Verify health, no-persistence behavior, tenant isolation and provider-disabled state after rollback.
- [ ] Record elapsed recovery time, operator actions, failed assumptions and evidence links.
- [ ] Obtain independent reviewer sign-off; do not claim recovery readiness from a written procedure alone.

## Post-launch assurance (deferred)

The independent third-party security assessment is a planned post-launch activity. Deferring it does not mean the assessment passed, and it must remain visible in the post-launch work register until completed.

Before engaging an assessor, freeze the exact post-launch target: source commit, immutable image digest, SBOM, build provenance, parser configuration and test environment. Use synthetic fixtures only; do not provide real customer identity evidence, production credentials or unrestricted production access.

The independent assessment should cover:

- malformed, truncated and adversarial JPEG/PNG/PDF inputs, parser differential behavior and resource exhaustion;
- file-type/content mismatches, metadata edge cases, oversized inputs and decompression-bomb-like inputs in an isolated harness;
- parser sandbox escape resistance, seccomp behavior on supported architectures, filesystem/network restrictions and process/resource limits;
- dependency/image vulnerabilities, secrets exposure, tenant isolation and error/log redaction;
- provider response tampering, ambiguous/multiple Inquiry matches, pagination, reference/template mismatch, retries and rate limits;
- fail-closed behavior for unknown, malformed and partial states.

Require a written scope and rules of engagement, assessor independence/qualification details, severity-graded findings, remediation owners, retest evidence and a final report tied to the exact assessed commit and artifact. Track findings to closure. Do not describe the assessment as complete until the report and retest evidence exist.

This post-launch activity does not waive the pre-launch internal CI, parser regression, privacy, provider qualification, infrastructure or operational acceptance gates. It does not authorize production changes or active testing against production.

## Approval record

For each proposed release or recovery event, record:

| Field | Required value |
|---|---|
| Environment | Explicit environment name; no assumption |
| Source commit | Full immutable commit SHA |
| Artifact | Image/AMI digest and provenance reference |
| Configuration | Version/digest; never secret values |
| Country/product scope | Exact approved set |
| Provider | Persona environment and activation state |
| Change approval | Link/reference and approving owner |
| Security/privacy approval | Named approver and timestamp |
| Operator | Named authorized operator |
| Verification | Test/evidence references and outcome |
| Rollback | Known-good artifact and tested procedure |
| Decision | Hold / approved for separately authorized change |

A missing, stale, contradictory or unverifiable item means **HOLD**. CI success alone never changes that decision.
