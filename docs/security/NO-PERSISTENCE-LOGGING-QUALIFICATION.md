# NP-01 — No-persistence logging and telemetry qualification

Status: **OPEN — deployment evidence required**
Last reconciled: 2026-12-05
Current source baseline: `579a84fd4e48bb30d44efa308ceb75e39a14c983` (PR #114 merge)

## Objective

Demonstrate that identity evidence, biometric material, document images, extracted identifiers, authentication tokens, provider request/response bodies and sensitive verification outcomes are not retained or exported by application logs, host logs, reverse proxies, container runtimes, telemetry agents, crash reporting or cloud logging services.

This is a qualification procedure and deployment standard. It is not evidence that any existing host or cloud account is configured this way.

## Code review performed

Reviewed the current `main` versions of:

- `apps/verification/src/server.ts`
- `apps/verification/src/provider-execution.ts`
- `apps/verification/src/sensitive-memory.ts`
- `apps/verification/src/provider-callback-relay.ts`
- `apps/verification/src/smile-id-webapi.ts`
- `apps/identity-core/src/http-server.mjs` (reviewed separately as the DII service, not as part of the MTS verification workload)
- `apps/verification/deploy/systemd/60-metadusk-no-persistence-journald.conf.example`
- `apps/identity-core/deploy/nginx/metadusk-identity.conf.example`

Findings:

1. The MTS verification HTTP server has no per-request access-log call and does not log request bodies, authorization headers, raw provider responses or raw provider errors. It includes a random request ID in responses, but does not write request-level records. Its standalone startup path writes fixed status messages to stdout: one when sandbox credentials are loaded and one with the configured bind host and port. These messages do not include credential values; the effective stdout/stderr sink still requires host-level verification.
2. MTS provider errors are normalized to generic errors; arbitrary provider exception text is not copied into HTTP responses. Provider results are reduced to an allowlisted response shape. The Smile ID provider-response readers are bounded, and the callback relay forwards only normalized events; these source controls do not prove external logging/telemetry sinks are disabled.
3. DII is a separate service. Its HTTP server's default structured request logger writes only a generated request ID, method, status code and duration. It does not include request path/query, headers, IP address, request body, identity claims or tokens. This is DII operational metadata, not MTS verification evidence; its stdout destination and retention must be reviewed independently.
4. The reference Nginx configuration disables access logging.
5. The example journald drop-in disables persistent journal storage and forwarding to syslog, kernel log, console and wall.
6. The evidence parser systemd unit sends stderr to null and uses the socket for stdout.

These are source/template observations only, not proof of deployed configuration. The current qualification baseline includes the dedicated-host-only coredump example added in PR #110; it remains reference-only and has not been installed. No running service, host, Cloudflare zone, AWS account, logging backend or telemetry vendor was inspected.

## Required deployment controls

### A. Verification application and process

- Do not add request/response logging middleware to verification endpoints.
- Never log request bodies, evidence, image/PDF bytes, OCR/MRZ text, biometric templates, tokens, authorization headers, provider payloads, provider exception messages or full verification result objects.
- Do not include raw URL paths or query strings in access records. Use fixed route templates only if operational metadata is explicitly approved.
- Send application stdout and stderr to a discard sink for the strict no-persistence verification process. Do not rely on application developers remembering not to log sensitive fields.
- Keep error responses generic and correlation identifiers random. Never use document numbers, user identifiers, tenant identifiers or provider reference values as request IDs.

### B. Container runtime

For a Docker-hosted verification service, configure the container with the `none` logging driver. Do not use the daemon default `json-file`, `local`, journald, syslog, Fluentd, GELF, Splunk, or a cloud logging driver for this workload.

Example deployment flag:

```sh
docker run --log-driver=none \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=64 --memory=768m --cpus=1 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --env NODE_ENV=production \
  <approved-image-reference>
```

This is an illustrative policy fragment, not a complete production deployment command. The approved image, network, secrets, health checks, resource limits and parser socket must be supplied and reviewed for the dedicated host. Do not run this command against a production or shared host as part of this audit.

Verify the effective container logging configuration using `docker inspect` and confirm `HostConfig.LogConfig.Type` is `none`. Capture the sanitized output as evidence; do not include environment variables, mounts containing secrets or full inspect output.

### C. systemd and journald

- Apply the dedicated-host journald profile only on a dedicated Metadusk verification host; never install its host-wide settings on a shared TradeMate host.
- Confirm the effective journal configuration, not just the presence of the example drop-in.
- Set the verification service's stdout and stderr to `null` (or an independently reviewed non-retaining socket) so the service does not depend on global journal defaults.
- Confirm there is no forwarding to syslog, rsyslog, journald remote, console, kernel log or a third-party agent.
- Confirm core dumps are disabled and no service manager captures process output elsewhere.

The existing `60-metadusk-no-persistence-journald.conf.example` is only a template. `Storage=none` alone is not sufficient evidence of the effective host configuration.

### D. Reverse proxy, CDN and edge

- Keep reverse-proxy access logs disabled for verification routes.
- Route error logs for the verification virtual host to a discard sink; do not retain request headers, body fragments, URLs, client IPs or upstream error details.
- Review CDN/edge request logging, Workers tailing, Logpush, request tracing, firewall event exports and analytics for the verification hostname and routes.
- Disable body/header capture and request sampling. Do not export raw client IPs or full URLs unless a separately approved legal/security requirement exists and the data is demonstrably outside the identity-evidence no-persistence boundary.
- Confirm edge logs are not copied to customer support tools, SIEM, analytics, alert payloads or third-party observability platforms.

### E. Cloud and third-party observability

Inventory every service that can observe or export runtime activity, including:

- AWS CloudWatch Logs, CloudWatch Agent, X-Ray, OpenTelemetry collectors, SSM session logging and host monitoring agents.
- Cloudflare Logpush, Workers observability/tail consumers, analytics exports and security-event integrations.
- Syslog/rsyslog, Fluent Bit/Fluentd, Vector, Datadog, New Relic, Sentry, Honeycomb, Grafana Loki/Tempo and any customer-operated SIEM.
- Container orchestration events, crash reporting, APM profilers, memory snapshots and backup systems.

For each service, record its owner, data fields, sampling, destination, retention, access roles and deletion behaviour. Disable payload capture and sensitive request attributes. Control-plane audit records may be retained only after a privacy/security review confirms that they contain no identity evidence, authentication material or sensitive verification output.

## Evidence collection procedure

Run only on a dedicated, approved non-production qualification host with synthetic evidence. Do not use real identity documents, real biometric data, customer tokens or production credentials.

1. Record host identity, OS/image version, deployment commit and configuration version.
2. Export effective (not merely source-file) systemd, journald, container logging, reverse-proxy and edge logging configuration. Redact secrets and unrelated infrastructure details.
3. Send synthetic canary requests containing unique markers in a fake document field, fake authorization token and fake provider error. Ensure all fixtures are synthetic and disposable.
4. Exercise success, validation failure, timeout, parser failure, provider failure, oversized body, client disconnect, process restart and host restart paths.
5. Search every accessible local and remote log, event, trace, metric label, alert, crash report, support export and backup destination for the canary markers and for evidence-like payloads.
6. Verify that container logs are unavailable because the runtime logging driver is `none`, and that no alternate stdout/stderr collector exists.
7. Verify that reverse-proxy and edge request logging are disabled or demonstrably exclude all sensitive fields and identifiers.
8. Verify access controls and retention/deletion settings for any approved operational metadata.
9. Repeat after restart and redeployment; check rotated logs, journal persistence, container log files, temporary files and external destinations.
10. Have an independent security/privacy reviewer sign the evidence pack and record any residual metadata collection.

## Evidence record (must be completed by the host owner)

| Evidence | Required record | Status |
|---|---|---|
| Dedicated host | Host ID, OS, owner, isolation proof | NOT PROVIDED |
| Container logging | Sanitized inspect result showing driver `none` | NOT PROVIDED |
| systemd/journald | Effective config and service stdout/stderr policy | NOT PROVIDED |
| Reverse proxy | Effective virtual-host config and log destination | NOT PROVIDED |
| Cloudflare/edge | Zone/hostname settings, Logpush and tail inventory | NOT PROVIDED |
| AWS/host agents | CloudWatch, X-Ray, SSM, agent and SIEM inventory | NOT PROVIDED |
| Canary test | Synthetic test matrix and search results across all sinks | NOT PROVIDED |
| Crash/swap/snapshot | Effective core dump, swap and snapshot policy | NOT PROVIDED |
| Retention/access | Destination inventory, access controls and retention proof | NOT PROVIDED |
| Independent review | Named reviewer, date, exceptions and sign-off | NOT PROVIDED |

Do not attach raw inspect output, environment dumps, tokens, identity data or production identifiers to the repository. Store evidence in an approved restricted location and link only to its sanitized evidence reference.

## Acceptance criteria

NP-01 can be marked closed only when:

- Every host, proxy, container, edge, cloud and third-party telemetry sink is inventoried.
- The effective configuration is verified on the dedicated non-production host.
- Synthetic canary tests show no sensitive marker or evidence payload in any sink, including after restart and rotation.
- The verification process has no alternate stdout/stderr, crash, trace, profiling or support export path that retains sensitive data.
- An independent security/privacy reviewer signs the evidence pack and all residual metadata is explicitly approved.

## Current decision

**NP-01 remains OPEN. Production remains NOT APPROVED.** This repository change does not prove that any deployed environment meets the policy. No production host, provider, credential, key, trust anchor or live customer data was accessed or changed.


## DII runtime hardening update — 2026-12-26

Repository-side safeguards are being added for the DII runtime separately from MTS:

- The DII HTTP server's default request-completion logger is a no-op. Structured request telemetry is emitted only when a logger is explicitly injected by a deployment/integration that has separately approved its fields and sink.
- Both DII production Compose profiles set the identity container logging driver to `none`.
- The dedicated DII Cloudflare tunnel container uses Docker's `none` logging driver, and its systemd stdout/stderr are discarded rather than journalled.
- Regression tests assert the default HTTP server emits no stdout and that all three DII runtime templates retain the no-persistence settings.

These are source/template safeguards only. They do not change the already-running DII container, Cloudflare Worker observability settings, AWS CloudWatch log groups, EC2 journald/systemd state, or any production service. The deployed Workers still have persisted invocation logs/traces enabled in the 2026-12-25 read-only snapshot; the two DII Lambda log groups still have no expiry policy. Do not claim NP-01 closed until the exact deployed configuration is separately reviewed and authorized, effective runtime settings are verified, and synthetic canary searches cover every sink. Do not shorten/delete existing CloudWatch records before legal-hold and incident-response review.


## DII dedicated-host read-only inspection — 2026-12-26

The owner authorized a strictly read-only SSM inspection of the dedicated DII host `i-0ecdbd413082e2c08` in `eu-north-1`. Command `58f00710-0344-43e2-9ae1-422347cb661b` completed successfully (response code 0).

Sanitized findings:

- Docker's daemon-default logging driver is `json-file`.
- Every running container returned by the DII name/image filter uses `json-file`, including the DII Cloudflare Tunnel, identity launch candidate, two retained identity release containers, email egress, DB egress and Mailpit.
- `cloudflared-dii.service` is active and reports `StandardOutput=journal` and `StandardError=journal`.
- `metadusk-dii-ipv6-egress.service` is active and reports `StandardOutput=journal` and `StandardError=inherit`.
- No DII identity systemd service appeared in the installed service-unit list; identity workloads are containerized.
- The effective journald drop-in `/etc/systemd/journald.conf.d/60-metadusk-no-persistence.conf` specifies `Storage=none`, `ForwardToSyslog=no`, `ForwardToConsole=no`, and `ForwardToWall=no`.
- `journalctl --disk-usage` reports 12.7 MB of archived and active journal files. No journal events or file contents were read; the metadata alone does not establish whether the files are stale or currently receiving writes.

Disposition: the PR #526 Compose/systemd safeguards are not reflected in the currently running container/tunnel configuration. The daemon default and active per-container drivers remain `json-file`; the tunnel service still directs output to journald. The journald no-persistence directive is present, but the on-disk footprint requires separate interpretation. NP-01 remains OPEN.

No environment values, secret values, key material, Docker logs, journal events, customer data or request payloads were read. No configuration, service, deployment, route, traffic, AWS resource or MTS resource was changed.

PR #527 merged a fixed, parameter-free DII SSM inventory document and safety regression test into `main`. The document remains repository-only; it has not been published or deployed to AWS Systems Manager and has not been run.


## Owner-authorized tunnel remediation — 2026-12-26

The owner authorized DII-only production remediation on the DII host. The merged canonical `apps/identity-core/deploy/systemd/cloudflared-dii.service` template from PR #526 was installed to both the release checkout and `/etc/systemd/system/cloudflared-dii.service`. The prior system unit was preserved as `/etc/systemd/system/cloudflared-dii.service.pre-np01-20261226`.

Post-change verification:
- `cloudflared-dii.service` is active/running with `StandardOutput=null` and `StandardError=null`.
- `metadusk-dii-production-vpc-cloudflared` is running with Docker log driver `none` and is attached to the DII IPv6-egress and private networks.
- Cloudflare API reports the `metadusk-dii-production-vpc` tunnel healthy with one active connection after the restart.

Remaining live runtime gaps:
- `metadusk-dii-identity-launch-candidate` remains healthy on the same `staging-main-33bcd72` image with `json-file`. It is manually launched, not managed by the available production Compose project. A guarded same-image recreation was rejected by a configuration-preservation preflight before cutover; the original container remained running and no existing logs were deleted.
- `metadusk-dii-email-egress-main-33bcd72` remains healthy with `json-file`; its recorded temporary Compose file was unavailable, so no recreation was attempted.
- Two retained DII release containers remain unchanged with their existing logging driver.
- The DII IPv6-egress systemd unit still directs output to journald. It was not restarted because its egress network also carries the TradeMate customer DB-egress workload.
- TradeMate customer DB-egress was explicitly left untouched. No MTS resource was changed.
- AWS Lambda log-group retention/KMS controls and the existing journald disk footprint remain unresolved. No CloudWatch retention, encryption, deletion-protection, log deletion or log-content read was performed.

No Docker daemon-wide logging default, application image/version, application environment, route, VPC target, DNS, secret/key, IAM, database or traffic configuration was changed. NP-01 remains OPEN.
