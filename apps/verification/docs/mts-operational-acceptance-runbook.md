# MTS Operational Acceptance and Recovery Runbook

## Purpose and boundary

This runbook defines the evidence required to accept, operate, recover and roll back the Metadusk Trust/Verification Service (MTS). It is an operational control document, not deployment authorization.

MTS remains a headless, stateless, no-persistence verification service. Persona is a backend provider and remains disabled unless the separate provider, country, product, privacy, legal, security and operational gates have been explicitly approved. Smile ID is excluded. TradeMate onboarding is post-launch and is not an MTS launch dependency.

**No action in this document authorizes production deployment, AWS or Cloudflare changes, DNS/tunnel/route changes, secret creation or rotation, provider activation, customer traffic, or a release.** Obtain explicit owner approval and follow the repository's existing protected change process before any such action.

## Current qualification posture

Treat these as separate evidence tracks; a green build is not proof of production readiness.

- **Batch 4 — verification engine:** provider-neutral runtime, Persona API-triggered Workflow adapter, country mappings, parser isolation and deterministic security regression coverage exist. Internal parser/security checks are pre-launch evidence. The independent third-party parser/security assessment is explicitly deferred to the post-launch assurance plan below; it is not represented as completed.
- **Batch 5 — country/product qualification:** the engineering cohort is NG, KE, ZA, GH, EG, UG, RW and SN. The owner has confirmed that the remaining seven country mappings and partner-admin approvals are complete; together with Nigeria's existing mapping, the eight-country mapping/partner-approval work is complete. Do not reopen this as an outstanding mapping task. Keep privacy/legal/product approvals and any separate provider activation decision distinct from mapping completion.
- **Batch 6 — operations:** the production artifact pipeline, hardened image/parser artifacts, infrastructure stack, dedicated production host, API/parser containers and MTS tunnel connector are deployed. The production API and parser are running; API health and parser readiness return HTTP 200. Remaining operational acceptance work is limited to evidence not yet signed off in the release record, such as access review, logging/retention, incident response and recovery/rollback acceptance.

The Persona eight-country activation guard is implemented in PR #255 and its exact-head CI passed. Review/merge remains subject to the repository's normal protected process; do not treat synthetic unit-test fixtures as live partner evidence.

### Production verification execution boundary — intentional policy state

The live production host was checked read-only on 2026-12-15. The API container is healthy at `172.21.0.5:8080`; `/health/live` and `/health/ready` both return HTTP 200. `/health/verification-ready` returns HTTP 503 with `runtime: disabled`, `approvedLiveRoutes: 0` and `releasePolicy: blocked_no_persistence`.

This is the expected fail-closed state under the current strict no-persistence policy, not a production-host or API-health failure. The control is implemented and behaving as designed. Do not bypass it by changing environment variables or entrypoints. Only revisit this state if the owner separately approves a change to the verification activation policy and the required cross-instance abuse/replay controls.

### Current production infrastructure evidence — 2026-12-15

Fresh read-only AWS inspection succeeded in account `661406600284`, region `eu-north-1`; the earlier Organizations-SCP access-denial note is stale and must not be repeated as current status.

- CloudFormation stack `metadusk-mts-production-artifacts` is `UPDATE_COMPLETE`.
- Dedicated MTS production EC2 host `i-04fdfcc376e4303a6` is running as `t3.small` in `vpc-001e54d388e980760`, private address `10.81.14.71`, with no public IPv4. IMDSv2 is required and the SSM Agent is Online.
- The host uses the dedicated MTS security group with no ingress rules and restricted egress for Cloudflare Tunnel, SSM interface endpoints and the S3 gateway endpoint. All four VPC endpoints inspected are `available`.
- The host-side `cloudflared-mts.service` is active and identifies the MTS production origin as `172.21.0.5:8080`. The `mts-production-api` container is healthy at that address; `mts-production-parser` is running.
- The deployed `metadusk-identity` Worker has its `MTS_BACKEND` VPC service binding configured. The Worker architecture inspection and host-side runtime inspection were read-only; no binding, route, secret or infrastructure change was made.

This confirms the production host deployment and host-side origin/tunnel configuration. Keep operational acceptance evidence tied to the current host, image and configuration; do not substitute historical staging-host observations.

### Fresh logging and audit inventory — 2026-12-15

The following read-only inventory was completed after the earlier production-host qualification. These are evidence gaps and configuration observations, not authorization to enable or reconfigure telemetry.

**AWS account / region: `661406600284` / `eu-north-1`**

- Trail `metadusk-mts-management-audit` is now active as a multi-region account trail, includes global service events and validates log files. It delivers management events only (no data events configured) to the dedicated MTS observability S3 bucket. This is account-wide audit coverage, not an MTS-only event filter. Recent delivery and S3 log/digest objects were verified.
- No AWS Config recorder/status was found in this region.
- No VPC Flow Logs were found for the MTS production VPC `vpc-001e54d388e980760`.
- The dedicated CloudWatch log group `/metadusk/mts/production/host` has since been provisioned, but host forwarding is not active and no log stream delivery has been verified.
- Local journald is present and has since been configured with bounded persistent storage (details below). Docker API/parser stdout/stderr capture remains disabled.

**Cloudflare shared gateway Worker: `metadusk-identity`**

- The deployed Worker is shared by DII and MTS through separate backend bindings. Its script settings report top-level `observability.enabled=false`, while nested `logs.enabled=true` and `traces.enabled=true`; both nested settings report `persist=true` and head sampling rate `1`.
- `logpush=false`; the account API returned no Workers Observability telemetry destinations and no account-level Logpush jobs.
- The settings report `redact_query_string=false`. This is a configuration observation, not proof that sensitive query values are currently present in telemetry. Review gateway URL/query handling and confirm no identity data, provider payloads, credentials, verification handles or unnecessary personal data can enter logs/traces before accepting the logging control.
- Cloudflare's aggregate observability usage query returned 54 events across the `metadusk-identity` service for the queried Dec 8–15 UTC window, with dataset breakdowns including `cloudflare-workers`, `otel` and `real-time-issues`. Because this Worker is shared, those aggregate counts cannot be attributed to MTS specifically. A fresh settings read on 2026-12-15 reconfirmed top-level `observability.enabled=false`, `logpush=false`, nested logs/traces enabled with persistence flags true, and no configured destinations/jobs. Treat the dashboard usage result as account/service-level evidence only, not as an accepted MTS monitoring feed.
- The inspected settings and usage API did not establish a contractual retention duration, deletion behavior, export destination, log-reader access review or MTS-specific event isolation. Those remain unaccepted evidence items. Because the shared Worker serves DII as well as MTS, no Worker setting or telemetry export was changed; the zero-cost-first plan does not treat its dashboard as an MTS-specific operational log source.

**Acceptance consequence**

Logging/monitoring is not yet accepted. Before any telemetry change, establish the minimum necessary event schema, sensitive-field redaction, data residency/retention/deletion requirements, authorized reader roles, alert ownership and incident evidence procedure. Keep MTS verification data stateless and non-persistent; telemetry must not become a secondary store for identity evidence or provider payloads. Any AWS CloudTrail/Config/Flow Logs, CloudWatch shipping, Cloudflare Logpush/destination, retention or Worker-setting change requires separate explicit owner approval. No such change was made during this inspection.

### Application and host logging qualification — 2026-12-15

A targeted source and host-side read-only inspection was completed after the Cloudflare settings review.

**Application source review**

- Reviewed `apps/verification/src/server.ts` on `main` (blob `3709d50e2918e76eb2f5493a055171b7cd0b7874`). The HTTP router parses the request URL and dispatches using `url.pathname`; the inspected server module contains no `console.*` or logger calls and does not emit raw request URLs, headers, bodies, provider exceptions or stack traces.
- The top-level request handler deliberately returns a generic `internal_error` response with a request ID and does not log the caught exception. Provider callback failures are normalized to generic responses.
- This is a bounded review of the verification HTTP server, not a repository-wide proof that no dependency, parser process, host agent or gateway emits sensitive telemetry. It also means application-level diagnostic evidence for MTS requests is currently limited.

**Production host — read-only SSM command `d8780ae6-de00-4125-8e47-a476214df411`**

- The initial SSM inventory command completed successfully against the dedicated production host. It did not change configuration and did not retrieve log contents or environment variables. A separate owner-approved command subsequently applied the bounded journald drop-in documented below.
- Both `mts-production-api` and `mts-production-parser` report Docker per-container log driver `none`. Thus Docker is not retaining their stdout/stderr in its container log stream, despite the Docker daemon's default driver being `local`.
- `cloudflared-mts.service` sends standard output to systemd journal (`StandardOutput=journal`; stderr inherits). `systemd-journald` is active and reports 36.7 MB total journal usage on the host. This does not identify the journal's retention period, persistence mode, access policy or forwarding destination.
- Both `/var/log/journal` and `/run/log/journal` exist. On 2026-12-15, a root-owned mode-0644 drop-in `/etc/systemd/journald.conf.d/60-mts-observability.conf` was installed and verified effective: `Storage=persistent`, `SystemMaxUse=50M`, `SystemKeepFree=1G`, `SystemMaxFileSize=10M`, `MaxRetentionSec=14day`. `systemd-journald` was restarted successfully; post-change journal usage was 35.6 MB. The drop-in bounds local journal size and age, but does not provide off-host durability.
- No running Fluent Bit, Vector, Filebeat, CloudWatch Agent, OpenTelemetry Collector, Promtail or rsyslog service was returned by the targeted service inventory. This is not an exhaustive proof that no other forwarding mechanism exists.
- The command used no CloudWatch output group and no S3 output target.

**Acceptance consequence**

The production API/parser containers still have no Docker stdout/stderr log capture. The verification server source intentionally avoids application logging. The host now retains only the existing systemd journal under the verified 14-day / 50 MB bounds; cloudflared writes to journald. No host log forwarder is installed and no application/container logging has been enabled. This provides bounded local diagnostics, not off-host durability or complete MTS request-level audit evidence. Preserve the no-persistence boundary: do not capture request bodies, identity evidence, biometrics, provider payloads, bearer tokens, callback secrets, verification handles or raw query strings.

### Approved observability implementation and remaining acceptance gaps — 2026-12-15

The owner separately approved data-minimized operational observability, AWS CloudTrail/Config/VPC Flow Logs, CloudWatch host/VPC logs, Cloudflare Logpush, dedicated AWS S3 and Cloudflare R2 destinations, and 90-day retention. The owner set a hard **USD 5/month ceiling** for MTS observability. Approval does not authorize verification route/provider activation, DII runtime changes, or any relaxation of the no-persistence policy.

**AWS S3 and CloudTrail — configured and verified**

- Dedicated bucket: `metadusk-mts-observability-logs-661406600284-eu-north-1` in `eu-north-1`.
- Public access block is enabled for all four controls; bucket ownership is BucketOwnerEnforced; default encryption is SSE-S3 (AES256).
- Lifecycle rule `mts-observability-expire-90-days` is enabled for 90-day object expiration and 90-day noncurrent-version expiration; incomplete multipart uploads are aborted after seven days.
- Trail `metadusk-mts-management-audit` is active, multi-region, includes global service events and validates log files. Its selector currently captures account management events only; no data events were configured. The trail is account-wide, not an MTS-only event filter.
- `GetTrailStatus` confirmed logging and recent successful delivery. S3 inventory confirmed CloudTrail log objects and digest objects under `aws-cloudtrail/`. This confirms delivery, not a completed independent digest-validation exercise.

**AWS CloudWatch host log destination — provisioned, forwarding not yet accepted**

- Log group `/metadusk/mts/production/host` exists in `eu-north-1` with 90-day retention.
- The dedicated MTS host role has inline policy `WriteMTSHostOperationalLogsOnly`, limited to `CreateLogStream`, `PutLogEvents` and `DescribeLogStreams` on that log group.
- The CloudWatch Agent is not installed or active. An SSM Distributor installation attempt failed while retrieving the package manifest with a `ValidationException: Require valid document name`; do not report the agent as installed.
- A one-off SSM CloudWatch-output qualification command did not complete and was cancelled; the log group still had no log streams. No host log delivery has been verified.
- The MTS VPC currently has S3 gateway and SSM/SSM Messages/EC2 Messages interface endpoints, but no `com.amazonaws.eu-north-1.logs` interface endpoint. The host has no public IPv4 and restricted egress. A Logs interface endpoint has a recurring per-AZ hourly charge; do not add one unless the cost is shown to fit the USD 5/month ceiling. Do not widen host egress as a workaround.
- The host's Docker API/parser log drivers remain `none`; `cloudflared-mts.service` writes to journald. Do not infer that either stream is being forwarded to CloudWatch.

**AWS Config and VPC Flow Logs — not enabled**

- Fresh control-plane checks still show no AWS Config recorder and no VPC Flow Logs for `vpc-001e54d388e980760`.
- These were not enabled because their delivery/evaluation costs have not been qualified against the hard USD 5/month ceiling. Any future Flow Logs must be narrowly scoped and field-minimized; do not enable ALL-traffic capture by default.

**Cloudflare R2 — destination provisioned; Logpush remains disabled**

- Dedicated R2 bucket `metadusk-mts-observability` exists in the EU jurisdiction, location `EEUR`, Standard storage class.
- Lifecycle rule `mts-operational-logs-expire-90-days` is enabled for all objects at 90 days.
- The owner created an account-scoped R2 API token. Its secret/access credentials were not copied into this runbook or chat.
- Cloudflare account Logpush jobs and Workers Observability destinations remain empty; no telemetry has been delivered to this R2 bucket.
- The `workers_trace_events` dataset for the deployed `metadusk-identity` Worker includes nested `Event`, `Exceptions` and `Logs` fields that can carry request details, exception text or console messages. The Worker is shared by DII and MTS, and the dataset does not provide a reliable route-level separation between those workloads. Therefore no shared-worker Logpush job was created. Do not export the shared dataset merely to complete the checklist; first provide an MTS-specific, data-minimized event source that excludes request URLs/query strings, IP addresses, headers, bodies, identity data, provider payloads, verification handles and credentials.
- The previously observed `redact_query_string=false` setting remains a configuration concern. No Worker setting, DII behavior or route was changed as part of this observability work.

**Zero-cost-first host observability — applied 2026-12-15**

- The owner selected the zero-cost-first approach under the hard USD 5/month ceiling. No CloudWatch Logs interface endpoint, NAT path or widened host egress was created.
- The production host now has `/etc/systemd/journald.conf.d/60-mts-observability.conf`, owned by root with mode 0644. Effective settings were read back after restarting `systemd-journald`: persistent storage, 50 MB maximum journal usage, 1 GB free-space reserve, 10 MB maximum journal file size and 14-day maximum retention.
- The post-change journal reported 35.6 MB. The filesystem had approximately 18 GB free at qualification. Journald remains active.
- `cloudflared-mts.service` continues to write to journald. API/parser Docker log drivers remain `none`; no new application logs, container logs or host forwarding were enabled.
- This is local, bounded diagnostic retention only. It is not a durable off-host copy and does not establish MTS-specific Cloudflare telemetry. Host loss can remove local journal evidence. No claim is made that the entire USD 5 allowance is spent or that a dedicated MTS budget alert exists.

**Cost-control qualification**

- The hard MTS observability ceiling is USD 5/month. No new interface endpoint, broad CloudWatch ingestion, full AWS Config recorder or ALL-traffic Flow Logs were enabled.
- The existing `Metadusk-Monthly-Cost-Budget` is USD 20 and is account-wide, not an MTS-only budget. Its latest reported actual spend was USD 34.974 and forecast USD 85.2, with actual/forecast notifications in alarm. These amounts must not be attributed to MTS alone.
- The current AWS connection returned AccessDenied when asked to list Cost Allocation Tags. A dedicated MTS-tag-filtered USD 5 budget could not be independently qualified or created through this access path. Do not claim that a dedicated MTS budget alert exists.
- CloudWatch Logs ingestion is subject to the regional free tier and usage pricing, but private host delivery also requires network reachability. Cost and network requirements must both be satisfied before forwarding is enabled.

**Current acceptance consequence**

AWS CloudTrail management-event delivery and the two 90-day object-storage destinations are provisioned. Bounded local journald diagnostics are active. Continuous host log forwarding, AWS Config, VPC Flow Logs, Cloudflare Logpush and MTS-specific application operational events remain unaccepted. Cloudflare's shared Worker dashboard is not counted as accepted MTS monitoring while top-level observability remains disabled and workload attribution is unavailable. No identity evidence, provider payloads, credentials or verification handles were intentionally logged. No verification route/provider was activated, no DII runtime behavior changed, and the strict no-persistence policy remains unchanged.

### Operator access and privileged-session review — 2026-12-15

A read-only IAM, EC2 and CloudTrail review was completed. This review distinguishes the production workload role from the identity that administers the host.

**Dedicated MTS workload role**

- The dedicated MTS production instance uses instance profile `MetaduskMTSProductionArtifactReader`. Its trust policy permits EC2 only; it has `AmazonSSMManagedInstanceCore` plus two inline policies: release-artifact reads and writes restricted to the MTS host operational log group.
- The artifact-read policy is limited to the MTS release-bundle prefix and the named production Cloudflare Tunnel token parameter, with KMS decrypt constrained by that parameter's encryption context. No secret value was retrieved.
- This is the EC2 workload identity. It is not the human/operator authorization boundary for SSM sessions or commands.

**Human/operator identity and MFA evidence**

- The account IAM inventory returned two IAM users and no IAM groups. The reviewed founder IAM user has no attached or inline IAM policies, no group membership, no registered IAM MFA device and no access keys. An explicit Organizations SCP denial prevented `iam:GetLoginProfile`; therefore console-login-profile status was not established.
- The AWS account summary reports `AccountMFAEnabled=0` and zero MFA devices in use. Treat root/account MFA as not verified and requiring correction; do not infer that the founder IAM user's console access is absent.
- IAM Identity Center has an active instance in `us-east-1`, owned by the Organizations management account. The current member-account access path was denied `sso:ListPermissionSets`, so permission-set assignments, individual operator mapping and Identity Center MFA enforcement could not be inspected. This is an access/evidence limitation, not proof that no Identity Center assignments exist.
- Sampled recent CloudTrail records (2026-12-08 through 2026-12-15) show SSM `StartSession` and `SendCommand` activity against production hosts through `AccountFullAccessRole`, which has the AWS managed `AdministratorAccess` policy. The events identify an Identity Center `onBehalfOf` user ID, but the member-account review could not resolve that ID to an authorized operator. The sampled STS session context records `mfaAuthenticated=false`; because Identity Center authentication policy and challenge evidence are not accessible from this account, this field alone is not conclusive evidence that an Identity Center MFA challenge was not completed.
- The evidence therefore does not establish a named, approved, least-privilege MTS operator set or verified MFA enforcement. Do not mark operator access as accepted.

**Separate shared DII/MTS host role observation**

- A different EC2 instance tagged `Metadusk DII and MTS production` uses instance profile `MetaduskDIIandMTSProductionInstanceProfile`, not the dedicated MTS host profile. Its role includes read access to a legacy non-production Cloudflare Tunnel parameter and the Persona Sandbox runtime secret.
- This is not the role attached to the dedicated MTS production host. It is recorded as a separate shared-host/environment-boundary observation for the relevant owner to review; no DII host, role or secret access was changed as part of this MTS work.

**Acceptance consequence and required owner action**

Operator access remains **unaccepted**. Before operational sign-off, the account owner/security administrator must:
1. Enable and verify root/account MFA and confirm the applicable Identity Center MFA policy.
2. Identify the individual Identity Center principals and permission sets assigned to this AWS account, and confirm the approved MTS operators.
3. Replace routine production SSM administration through account-wide `AdministratorAccess` with an explicitly approved, least-privilege operator path scoped to the required MTS instance(s) and approved SSM actions. Retain separately controlled break-glass access with MFA and auditable approval.
4. Define operator access review cadence and session/command approval, evidence retention and incident attribution.

These are proposed access-control changes, not completed actions. They require explicit owner approval and must not be implemented by weakening the Organizations SCP or changing DII access as a workaround. No IAM, Identity Center, SSM or host-role configuration was modified during this review.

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
