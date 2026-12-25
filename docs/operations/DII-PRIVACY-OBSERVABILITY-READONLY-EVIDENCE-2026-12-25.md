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
