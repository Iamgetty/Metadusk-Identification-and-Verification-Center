# DII commercial entitlement verification contract

**Status:** design contract only. No entitlement issuer, billing provider, signing key, checkout, webhook, entitlement database or runtime enforcement is currently configured. DII must not infer an active paid entitlement from a client-supplied plan ID or environment variable.

## Trust boundary

The future commercial authority is responsible for issuing, renewing, suspending and revoking entitlements. DII is a relying party: it verifies an authority-signed entitlement and enforces the resulting plan boundary. The DII identity-token signer is not automatically the commercial entitlement signer; the two authorities and key lifecycles must remain separate unless a security review explicitly approves a shared trust boundary.

The entitlement must be cryptographically authenticated before claim validation. A client-provided JSON object, unsigned JWT, plan selector output, environment variable or billing-page state is not proof of payment or authorization.

## Required signed claims

The versioned entitlement envelope must bind at least:

- `schema_version`: supported entitlement schema.
- `issuer`: exact allow-listed commercial authority.
- `subject`: customer account identifier at that authority.
- `tenant_id`: exact DII tenant identifier; never accept a wildcard tenant.
- `entitlement_id` and `jti`: unique entitlement and token identifiers for audit/replay controls.
- `plan_id` and `installation_mode`: must match one catalogue entry and its defined mode.
- `status`: only `active` may grant paid capabilities; suspended, cancelled, expired, pending and unknown states deny.
- `issued_at`, `not_before`, `expires_at`: bounded validity window with clock-skew policy.
- `usage_allowances`: explicit, non-negative integer limits for only catalogue-defined meters. Omitted or unapproved allowances do not mean unlimited usage.
- `overage_enabled`: explicit boolean; default false. No silent upgrade or overage.

The verifier must reject unknown schema versions, unknown plans, plan/mode mismatches, unapproved plans, missing required claims, invalid timestamps, excessive validity windows, tenant mismatch, unsupported meters, negative/fractional limits and any attempt to grant capabilities absent from the versioned plan catalogue. Capabilities are derived from the trusted catalogue, never accepted from entitlement claims.

## Verification and enforcement

1. Verify the signature against a pinned, operator-configured commercial-authority key set with key IDs and controlled rotation. Unknown keys and algorithms fail closed.
2. Validate issuer, audience/relying-party identity, tenant binding, schema, plan, status and time bounds.
3. Derive capabilities and usage limits from the local versioned catalogue. Entitlement claims may restrict catalogue capabilities, never expand them.
4. Enforce the installation mode independently from the commercial plan. A paid entitlement cannot turn volatile standalone persistence into durable storage, enable disabled OAuth/OIDC features, or activate MIS before its adapter is released and qualified.
5. Apply usage limits at the authoritative durable counter. Process-local counters are not acceptable for cross-instance or billable usage enforcement.
6. Define revocation freshness explicitly. If the revocation authority is unavailable beyond the approved freshness window, fail closed for paid-only operations; do not silently treat stale status as active.
7. Audit entitlement issue, renewal, key rotation, validation failure, suspension, revocation and plan change without logging bearer tokens or signing material.
8. Require explicit customer consent and a reviewed data cutover before changing installation mode. Never migrate or delete customer data as a side effect of a plan renewal.

## Current fail-closed policy

- No commercial authority or trusted entitlement key set is configured.
- All prices and numeric usage allowances remain unapproved in the commercial catalogue.
- Checkout and billing are disabled.
- The plan selector is informational and release-gated; it is not an entitlement issuer.
- No plan token or client-supplied plan value grants runtime capabilities.
- MIS is unavailable while under development.
- Customer Database remains unavailable until adapter qualification and commercial release approval are complete.
- Standalone remains explicitly non-durable and release-gated.

## Decisions required before runtime implementation

Metadusk must approve the commercial system of record and issuer, signing algorithm/key custody and rotation, customer/tenant identifier mapping, revocation/status transport and freshness SLA, entitlement validity period, usage-counter authority, overage policy, grace-period behavior, and billing dispute/suspension semantics. The runtime verifier can be implemented against this contract after those trust and operational decisions are approved; selecting these implicitly in DII would create an unaudited commercial authority and is not safe.
