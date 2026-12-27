> **Historical snapshot — superseded for current launch status (2026-12-27).** This evidence predates the current DII Edge/State Authority wiring and later witness provisioning. Use [the canonical DII launch path](../launch/DII-CANONICAL-LAUNCH-PATH.md) for the current inventory; preserve this file as the original December 25 evidence record.

# DII privacy observability — read-only control-plane evidence

**Observed:** 2026-12-25  
**Method:** Cloudflare Workers settings and observability-destination GET requests only.  
**Initial scope:** `metadusk-identity`, `metadusk-dii-edge`, `metadusk-dii-email-relay`, and `metadusk-dii-signer`. A follow-up read-only check of `metadusk-dii-state-authority` is appended below.  
**Change status:** No Worker settings, versions, bindings, secrets, routes, destinations, or traffic were changed. No secret values or invocation payloads were retrieved.

## Observed configuration

All four Workers report `logpush=false`. The account's Workers Observability destinations list is empty.

| Worker | Observability | Logs | Invocation logs | Log persistence | Traces | Trace persistence | Query-string redaction |
|---|---:|---:|---:|---:|---:|---:|---:|
| `metadusk-identity` | disabled | enabled | enabled | enabled | enabled | enabled | disabled |
| `metadusk-dii-edge` | enabled | enabled | enabled | enabled | enabled | enabled | enabled |
| `metadusk-dii-email-relay` | disabled | enabled | enabled | enabled | enabled | enabled | disabled |
| `metadusk-dii-signer` | enabled | enabled | enabled | enabled | enabled | enabled | disabled |

For each Worker, log and trace head-sampling rates are configured to 1.0 (100%). The settings API reported no Logpush destination. The empty destination list does not disable Cloudflare's built-in persisted invocation logs or traces.

## Security and privacy disposition

1. Persistent invocation logs and traces are enabled on all four Workers. This is a confirmed configuration fact, not proof that sensitive identity or authentication payloads are present in those records.
2. Query-string redaction is disabled on the shared gateway, email relay, and signer. It is enabled on the DII-only edge Worker.
3. The shared gateway and dedicated DII edge are both in scope for DII traffic. The shared gateway also has an independent MTS binding; this evidence does not authorize or propose any MTS change.
4. No event contents, trace payloads, retention periods, access-control assignments, deletion behavior, or support/export paths were inspected. Those require an approved privacy/security evidence review.
5. Consequently, NP-01 remains **OPEN**. Do not infer that the no-persistence requirement passes from `logpush=false` or an empty external-destination list. Before identity traffic, an independent reviewer must verify event fields, built-in retention/access controls, query redaction, and all alternate telemetry sinks against the approved data-minimization policy.

## Required follow-up evidence

- Obtain a reviewed, redacted sample/schema of the actual invocation-log and trace fields, without exposing customer data.
- Verify Cloudflare retention and access controls for persisted logs/traces and any account-level exports.
- Decide through the approved privacy/security process whether persistent invocation logs/traces are compatible with the DII data-minimization policy. If not, prepare a reviewed configuration change for separate authorization; do not change production settings as part of this evidence collection.
- Confirm whether query strings can contain identifiers, tokens, codes, or other sensitive values; preserve or tighten redaction only through a separately reviewed and authorized change.
- Obtain independent reviewer sign-off and link the restricted evidence packet in the evidence register.

## Limitations

This is a read-only configuration snapshot. It does not establish the contents of logs/traces, actual request handling, data residency, retention duration, or the absence of other observability sinks. It is not a privacy approval, security assessment, production acceptance, or deployment authorization.


## Follow-up — DII State Authority Worker — 2026-12-25

A separate read-only GET of the deployed `metadusk-dii-state-authority` script settings was performed after the initial four-Worker snapshot. This Worker was not included in the original table above.

| Worker | Observability | Logs | Invocation logs | Log persistence | Traces | Trace persistence | Query-string redaction | Logpush |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `metadusk-dii-state-authority` | enabled | enabled | enabled | enabled | enabled | enabled | disabled | disabled |

- Log and trace head-sampling rates are both 1.0 (100%).
- No tail consumers were configured in the returned script settings.
- The Worker has persistent built-in invocation logs and traces enabled despite Logpush being disabled.
- No invocation-log contents, trace payloads, retention periods, access-control assignments, or export paths were read.
- No Worker settings, bindings, secrets, versions, routes, or traffic were changed.

This extends the confirmed persistence finding to the DII State Authority Worker. NP-01 remains **OPEN**; the no-persistence requirement cannot be considered met from the current configuration. Query-string redaction is disabled on this Worker as well. The privacy/security reviewer must include this Worker in the field-level and retention/access review.

## Follow-up — DII application telemetry source review — 2026-12-25

**Source reviewed:** `apps/identity-core/src/http-server.mjs` and `apps/identity-core/test/http-observability.test.mjs` at main commit `36dbeda0c14be0ad0abe34a00bcb84727d71715e`.

- The HTTP completion logger constructs an allowlisted record with exactly five fields: generated request ID, HTTP method, status code, bounded duration, and fixed event name.
- The record omits request path/query, headers, IP address, user agent, request/response bodies, identity claims and tokens.
- Existing tests assert the exact five-key shape and verify that a synthetic password, session token, email address, MFA challenge and code are absent from telemetry. They also verify that the request path is not included and that logger failure does not break the HTTP response.
- The latest PR #499 workflow's Identity core tests job completed successfully. This is repository test evidence, not a new production runtime test.

**Important sink limitation:** the HTTP server's default logger writes the allowlisted record to stdout. The tests inject an in-memory logger and do not qualify the deployed container logging driver, host stdout/stderr handling, Cloudflare invocation logs/traces, or any downstream collector. Therefore this source-level allowlist does not close NP-01 and does not establish that operational metadata is non-persistent.

### Remaining source/runtime qualification

1. Confirm the exact deployed DII image commit and effective container logging driver without exposing environment variables or secret mounts.
2. Verify host stdout/stderr, journald, systemd, crash/core-dump, swap and monitoring-agent behavior on the existing DII host using sanitized read-only evidence.
3. Obtain Cloudflare's actual event/trace field schema, retention duration, access roles, export/support paths and deletion behavior for all five Workers.
4. Reconcile the approved DII telemetry policy with the fact that built-in invocation logs and traces are persistently enabled and sampled at 100%.
5. Have the independent privacy/security reviewer approve the final field and sink inventory before any production settings change is proposed.

## Follow-up — AWS CloudWatch log-group inventory — 2026-12-25

**Method:** AWS `DescribeLogGroups`, `DescribeInstances`, and Systems Manager `DescribeInstanceInformation` read-only API calls in `eu-north-1`. No log streams or event contents were read.

| Log group | Retention | Customer-managed KMS key | Deletion protection | Stored bytes |
|---|---|---|---|---:|
| `/aws/lambda/metadusk-dii-audit-witness-v3` | No expiry policy returned | None associated | Disabled | 4,996 |
| `/aws/lambda/metadusk-dii-kms-signer` | No expiry policy returned | None associated | Disabled | 6,701 |

- The two DII Lambda log groups are configured without a retention expiry; CloudWatch does not automatically expire these events under a missing retention policy.
- No customer-managed KMS key association or log-group deletion protection was returned for either group.
- The DII EC2 instance `i-0ecdbd413082e2c08` remains running, private address `10.80.1.64`, with its SSM managed-instance status `Online`. This confirms management-plane reachability only; no host command was executed and no effective Docker/journald/stdout configuration was inspected.
- The only other matching host log group returned was `/metadusk/mts/production/host` with a 90-day retention. It is MTS-owned and is recorded only to distinguish it from DII; no MTS resources were changed or inspected further.
- The inventory returned four log groups total in the region. No DII EC2 host log group was present in that inventory; this does not prove the host has no local logs or other telemetry agents.

**Disposition:** This adds two confirmed AWS persistence sinks to NP-01. The log-group settings are a material privacy/retention gap, but no retention, encryption, deletion-protection, or logging changes were made. Do not delete, shorten, or alter log retention until the privacy/security owner has reviewed legal-hold and incident-response requirements and explicitly authorized the exact change.

No production configuration or application code was changed by this evidence collection. NP-01 remains **OPEN**.
