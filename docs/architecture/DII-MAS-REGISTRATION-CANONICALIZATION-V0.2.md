# DII–MAS registration canonicalization proposal (v0.2)

**Status:** Joint protocol design proposal only. Not normative, not approved, and not an implementation contract.  
**Date:** 2026-12-17  
**Scope:** Deterministic request binding for the credential-free DII registration request and the MAS pre-DII enrollment intent.

## 1. Purpose and constraints

DII and MAS need byte-for-byte identical request binding for the same logical registration. The current v0.1 implementation does not define a shared canonical byte representation, and MAS's current email/display-name normalization is implementation evidence only. This document proposes a deterministic framing structure while deliberately leaving identity-field normalization decisions open for joint approval.

The full idempotency scope remains (tenantId, clientId, registrationRequestRef) in both services. MAS's current v0.1 repository scope omits clientId; this proposal does not change that implementation.

The canonical input is credential-free. It must never include a password, password verifier, MFA secret, bearer token, HTTP signature, MAC key, or other authentication secret.

## 2. Proposed versioned framing

Avoid relying on incidental JSON serializer behavior. The candidate encoding is a typed, length-prefixed UTF-8 field sequence with a domain/version prefix:

- Domain prefix: the exact ASCII bytes DII-MAS-REGISTRATION followed by one NUL byte.
- Protocol/version tag: the exact ASCII bytes v0.2 followed by one NUL byte.
- Each field is encoded in ascending field-ID order as:
  - unsigned 16-bit field ID, big-endian;
  - unsigned 32-bit byte length, big-endian;
  - exactly that many UTF-8 bytes.
- No implicit separators, locale-sensitive formatting, platform newline, JSON serializer, or trailing terminator is used.
- Required fields may not be null or omitted. Empty values are rejected unless the field-specific validator explicitly permits them.
- Unknown field IDs are rejected for this version; a future semantic change requires a new version tag and new golden vectors.
- Lengths are byte lengths after UTF-8 encoding, not character counts. Reject invalid UTF-8 and lengths outside the protocol's bounded request limits before allocation.

Candidate field registry:

| ID | Field | Value source | Normalization status |
|---:|---|---|---|
| 1 | tenantId | Authenticated tenant context | Preserve exact validated identifier bytes; no trimming or case folding proposed. |
| 2 | clientId | Authenticated client context | Preserve exact validated identifier bytes; no trimming or case folding proposed. |
| 3 | registrationRequestRef | Stable caller-supplied idempotency reference | Preserve exact validated identifier bytes; no trimming or case folding proposed. |
| 4 | email | Validated identity request | **Unresolved:** shared trim, Unicode, local-part/domain case and internationalized-domain policy required. |
| 5 | displayName | Validated identity request | **Unresolved:** shared Unicode normalization and whitespace policy required. |

The field IDs and framing are a candidate for review, not a frozen wire format. Identifier syntax/maximum lengths and the identity-field policies must be agreed before vectors can become normative.

## 3. Request-binding MAC

After both services agree on the exact canonical bytes, MAS may compute a keyed request-binding MAC over those bytes using a separately approved MAC algorithm and key version. The MAC algorithm and key-management design are intentionally not selected here.

- The MAC binds tenant, client, request reference and every DII-idempotent identity attribute.
- It excludes password material and all authentication secrets.
- Store the MAC plus a non-secret key-version identifier; never log the MAC or key.
- Compare MACs in constant time.
- Missing key versions or failed MAC verification fail closed. Never fall back to an unkeyed digest.
- Golden vectors must include the canonical bytes and expected MAC only after the algorithm and test key are explicitly fixed in a test-only fixture. Production keys must never appear in vectors.

## 4. Required shared golden-vector suite

Both repositories must consume the same language-neutral vector file and assert identical canonical bytes. At minimum include:

1. Baseline ASCII tenant/client/reference, email and display name.
2. Display name with composed and decomposed Unicode forms.
3. Leading/trailing and repeated internal whitespace in display name.
4. Email with surrounding whitespace.
5. Email local-part case variation and domain case variation.
6. Internationalized email domain / IDNA representation.
7. Empty, omitted, and null required fields (each must have an explicit expected rejection or encoding).
8. Same reference under a different client and under a different tenant.
9. Embedded NUL, invalid UTF-8, overlong fields and maximum accepted field lengths.
10. A future-version tag and unknown field ID (must be rejected by v0.2).

The vector suite must pin the exact input object, normalization result, canonical hex bytes, rejection reason where applicable, and (once approved) test-only MAC output. No vector may be generated from whichever implementation happens to run first; the expected output is reviewed protocol data.

## 5. Open decisions blocking normative adoption

- Whether this field-ID framing is accepted or a different canonical encoding is preferred.
- Tenant/client/reference character set, case sensitivity, maximum lengths and whether IDs are opaque.
- Email normalization, including Unicode handling, local-part case semantics, domain case folding and IDNA policy.
- Display-name Unicode normalization, edge trimming and internal whitespace treatment.
- Whether additional DII-idempotent attributes exist and therefore must be included.
- MAC algorithm, key identifier format, key custody, rotation, retention and loss recovery.
- Canonicalization compatibility and migration from v0.1 without silently reinterpreting existing idempotency records.

DII's identity-authority normalization is the semantic source of truth. MAS must not independently invent a different normalization. Both repositories must implement the same approved rules and pass the same vectors before v0.2 can be considered.

## 6. Explicit non-actions

This proposal does not change v0.1, select a MAC algorithm or key-management product, define an endpoint, status, database, schema, migration, repository interface or runtime, or authorize implementation, provisioning, deployment or production use. It does not resolve the six DII storage/authority profiles. The separately operated state-service direction remains scoped to standalone + first-party; MIS + first-party remains unresolved.


## 7. DII identity-normalization source audit — 2026-12-17

The current DII main-branch implementation was inspected directly:

- `apps/identity-core/src/identity-service.mjs` exports `normalizeEmail(value)`: non-string is rejected; the value is processed with ECMAScript `trim()` then `toLowerCase()`; the normalized string must be at most 254 JavaScript UTF-16 code units and match `^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$`. The entire address is lowercased, including the local part. No NFC or IDNA conversion is performed by this function.
- The same service's registration path validates `displayName` as a string, rejects U+0000–U+001F and U+007F, trims the edges, and requires 1–100 JavaScript UTF-16 code units after trimming. Internal whitespace is preserved. No Unicode normalization is performed.
- This describes the current implementation, not yet an approved cross-service v0.2 protocol. In particular, the email regex does not itself reject every control character (for example NUL); storage/runtime boundaries need an explicit control-character rule before adopting the legacy behavior unchanged.

The current MAS main implementation was inspected directly:

- `packages/authentication/src/identity-registration-service.mjs` first requires email and displayName to be already edge-trimmed, then builds the DII request with email lowercased and displayName trimmed.
- MAS's displayName validator checks string length but does not reject the DII-rejected control characters.
- Consequently, MAS and DII do not currently accept the same raw input domain. MAS rejects edge whitespace that DII's `IdentityService` normalizes; MAS does not independently enforce DII's displayName control-character rule.
- MAS's normalization is not a normative standard and must not override DII identity semantics.

### Candidate v0.2 normalization policy for joint approval

The following candidate deliberately starts from DII's current identity semantics while closing the input-validation gaps. It is not normative until approved by both contract owners:

| Field | Candidate normalization/validation |
|---|---|
| tenantId, clientId, registrationRequestRef | Opaque, exact validated strings; no trim, case-folding or Unicode normalization. Their syntax, maximum UTF-8 byte lengths and allowed Unicode policy must be pinned separately. |
| email | Require a string; reject C0 controls U+0000–U+001F and DEL U+007F; apply ECMAScript-compatible Unicode edge trim; apply default Unicode lowercase to the entire address; validate the DII address shape; cap normalized value at 254 UTF-16 code units and separately enforce the canonical UTF-8 byte bound. No NFC, IDNA mapping or local-part preservation is implied. |
| displayName | Require a string; reject U+0000–U+001F and U+007F before trimming; apply ECMAScript-compatible edge trim; preserve internal whitespace and code-point sequence; require 1–100 UTF-16 code units after trimming; no NFC/NFKC is applied. |

For deterministic cross-language implementations, the contract must define the Unicode data/version or use a pinned normalization library and shared vectors; it must not rely on each runtime's unspecified Unicode database version. The candidate must also define handling of unpaired UTF-16 surrogates and reject malformed scalar sequences before UTF-8 encoding.

### Required parity corrections before v0.2 implementation

1. MAS must accept/reject the same raw identity strings as the approved DII normalizer, rather than requiring pre-trimmed values only.
2. MAS and DII must share one normalization implementation/specification and golden vectors; do not duplicate ad hoc trim/lowercase logic.
3. Both services must reject prohibited control characters consistently, including NUL, before persistence or canonical encoding.
4. The canonicalization fixture must record raw input, normalized value, UTF-8 bytes, field length, acceptance/rejection and stable error class.
5. The legacy v0.1 route/schema must remain unchanged. Any validation tightening or normalization change belongs to an explicitly versioned v0.2 contract and migration plan.

No code or tests were changed. The policy above is a candidate for owner review only.


## 2026-12-17 owner selection and implementation amendment

The project owner has selected Amazon Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1 for the separately operated identity-state service serving standalone + first-party DII only. DII Identity Core remains database-free and accesses the state service only through a private IAM-authenticated API Gateway + Lambda + RDS Data API boundary. See [the selected Aurora state-authority ADR](ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This product/region selection does not finalize DII/MAS v0.2 canonicalization, MAC key lifecycle, registration activation, enrollment-intent persistence or privacy/recovery contracts. It does not qualify production use or extend the service to MIS + first-party.

## 2026-12-18 owner-approved DII KMS HMAC amendment

The project owner approved AWS KMS HMAC_256 for DII registration request digests and identity-identifier fingerprints. The implementation contract is recorded in [DII KMS HMAC keyring and fingerprint design](DII-KMS-HMAC-KEYRING-AND-FINGERPRINT-DESIGN.md).

- Registration request binding uses a dedicated KMS HMAC key and stores the 32-byte HMAC as lowercase hexadecimal plus a logical key-version label.
- Identifier fingerprints use a separate KMS HMAC key and a separate logical key-version namespace.
- KMS algorithm: `HMAC_SHA_256`; KMS key spec: `HMAC_256`; key usage: `GENERATE_VERIFY_MAC`.
- The state-authority Lambda, not MAS or a caller-supplied API client, is the intended KMS MAC boundary. The runtime role will receive only GenerateMac/VerifyMac on exact key ARNs.
- Historical key versions remain available for verification and lookup during rotation. Missing versions fail closed; no unkeyed fallback is allowed.

This approval does **not** approve the canonical field normalization or framing proposal. Registration canonical bytes, Unicode behavior and shared golden vectors remain unresolved. Therefore the KMS provider is implemented as a branch-only primitive, but registration and identifier MAC generation are not yet wired into the API contract. No AWS KMS key, alias, policy, IAM permission or runtime configuration has been created or changed.


## 2026-12-18 candidate framing implementation (not normative)

A branch-isolated encoder now implements the candidate typed/length-prefixed frame in `services/identity-state-authority/src/registration-canonical-v02.mjs`. It performs no email or display-name normalization; inputs must already have been normalized by the eventual shared protocol implementation. The encoder rejects missing/empty/unknown fields, non-string values, unpaired UTF-16 surrogates and canonical messages exceeding 4096 bytes (the KMS MAC message limit).

A language-neutral baseline fixture is available at [fixtures/dii-mas-registration-v0.2-baseline.json](fixtures/dii-mas-registration-v0.2-baseline.json), with a deterministic byte-for-byte test in `services/identity-state-authority/test/registration-canonical-v02.test.mjs`.

This is deliberately an isolated candidate implementation to make the framing proposal testable. It does **not** make the field registry, field limits, normalization rules or framing normative. Do not wire it into registration, MAS, or identifier fingerprint generation until the contract owners approve the complete v0.2 field and normalization contract and both repositories consume the same reviewed vectors.


## 18. Proposed shared normalization contract for owner review — 2026-12-18

**Status: proposal only; not approved or normative. No runtime or fixture changes are authorized by this section.**

This proposal separates raw input, validated semantic value, and canonical bytes. The same reviewed rules and language-neutral vectors must be implemented by DII and consumed by MAS; MAS must not create a second identity-normalization authority. The existing v0.1 behavior remains unchanged.

### Proposed field rules

| Field | Raw-input handling | Proposed canonical value | Rationale / unresolved decision |
|---|---|---|---|
| tenantId, clientId, registrationRequestRef | Require ASCII strings matching a versioned, bounded identifier grammar; reject whitespace, controls and non-ASCII rather than silently repairing them. | Preserve exact bytes; case-sensitive and opaque. | Avoid Unicode/case collisions in authority scope. Exact grammar and byte limits must be agreed against existing issued IDs. |
| email | Require a string; reject C0 controls, DEL and malformed Unicode. Apply edge trimming only. Parse local part and domain separately. | Preserve local-part case and bytes; convert domain to IDNA2008 A-label form and lowercase ASCII domain. Reject unsupported internationalized local parts until EAI behavior is specified. | Avoid assuming all mail systems treat local parts as case-insensitive. Confirm IDNA profile, trailing-dot handling, quoted local parts and compatibility with existing DII identities. |
| displayName | Require valid Unicode scalar values; reject C0 controls and DEL; normalize to NFC; trim Unicode whitespace at edges; preserve internal whitespace and case. | NFC UTF-8, edge-trimmed; 1–100 Unicode scalar values and bounded UTF-8 bytes. | NFC makes canonically equivalent text deterministic without compatibility-folding. Confirm whether current UTF-16-unit limit is retained or replaced by scalar/byte limits. |
| phone | Require explicit country/region context when input is not already international; never infer a default country from deployment/user locale. Parse using a pinned numbering-plan library/version. | E.164 number with a leading plus sign (`+`) and country code; reject extensions in the identifier value or model them as a separate field. | Library/version and treatment of short codes, shared numbers and extensions need agreement. |
| government_id | Require explicit issuing authority/jurisdiction and identifier type; reject missing issuer context. | Preserve issuer, jurisdiction, type and value as separate typed fields; preserve value exactly after only transport-level validation. No punctuation stripping, zero removal or case folding by default. | Issuer-specific normalization may be added only through a versioned issuer profile with collision analysis. |
| provider_subject | Require explicit issuer/authority identifier plus subject; do not accept a delimiter-concatenated opaque string. | Encode issuer and subject as separate typed fields. Preserve subject exactly; issuer normalization follows a pinned URI/authority profile. | Prevent collisions across identity providers and avoid ambiguous delimiter parsing. |

### Cross-cutting rules

1. Validate Unicode scalar sequences before normalization or UTF-8 encoding; reject unpaired surrogates and malformed UTF-8.
2. Reject prohibited controls before trimming. Trimming must never erase a prohibited control and turn an invalid input into a valid one.
3. Define field limits in both semantic units (where relevant) and UTF-8 bytes. Enforce the 4096-byte canonical-frame ceiling before KMS calls.
4. Pin Unicode, IDNA and phone-number metadata/library versions. A library upgrade that changes canonical output requires a protocol-version decision and migration analysis.
5. Keep raw input, normalized semantic value and canonical bytes distinct in tests and documentation. Never log raw identifiers or canonical frames.
6. Do not normalize government identifiers or provider subjects with generic lowercase, punctuation removal, Unicode compatibility folding or whitespace collapsing.
7. The registration field registry must include every DII-idempotent attribute and authenticated tenant/client scope. Authentication secrets remain excluded.
8. Identifier fingerprint framing must encode issuer/jurisdiction components explicitly where applicable; the current candidate three-field frame is insufficient for government IDs and provider subjects if those semantics are adopted.
9. A normalization change that can merge previously distinct identifiers requires a collision report, dual-read/re-index strategy and separately approved migration. Do not rewrite existing identity records in place.
10. v0.1 records and behavior must not be silently reinterpreted as v0.2.

### Required shared review vectors

For each field, fixtures should contain raw input, expected accept/reject result, normalized semantic components, UTF-8 byte lengths and canonical frame hex. Include email local-part/domain case variations, Unicode domain variants and IDNA edge cases; composed/decomposed display names and whitespace/control cases; phone inputs with and without explicit region; government IDs with issuer differences, leading zeroes and punctuation; provider subjects with same subject under different issuers; and tenant/client/reference case and non-ASCII cases.

### Decisions still required

The proposal needs explicit agreement on identifier grammar/limits, email syntax and IDNA profile, EAI support, display-name length units, pinned Unicode/phone library versions, government-ID issuer profile format, provider issuer URI rules, and whether these choices are compatible with existing identity records. Until then, retain the existing candidate encoders as isolated testable framing only; do not wire them into handlers or create normative vectors.


## 19. Compatibility impact audit — 2026-12-18

A fresh read-only source check against the current default branches confirms that the proposal in section 18 is **not a drop-in continuation of v0.1**:

- DII normalizeEmail() currently applies JavaScript trim() and toLowerCase() to the entire address, including the local part, then applies a 254 UTF-16-code-unit bound and a simple address-shape regex. It does not perform NFC or IDNA conversion.
- DII display-name validation currently uses JavaScript trim(), rejects U+0000–U+001F and U+007F, and enforces 1–100 UTF-16 code units. It preserves internal whitespace and does not apply NFC.
- MAS v0.1 requires email and display name to already be edge-trimmed, lowercases the entire email before calling DII, and trims display name. Its validator does not enforce DII's display-name control-character rule.
- The proposed email rule (preserving local-part case and IDNA-normalizing the domain) can produce a different canonical identifier from the existing DII behavior. The proposed NFC/scalar-count display-name rule also differs from the existing UTF-16-code-unit rule.

Therefore, adopting the proposal may change duplicate detection, account matching and idempotency outcomes for existing identities. Before selecting it, inventory existing email/identifier records and uniqueness constraints, calculate collision classes under each candidate policy without modifying data, and decide whether v0.2 is a new versioned identity key or a compatibility-preserving policy. Do not rewrite existing identifiers or silently merge identities.

The safest migration sequence is: (1) approve semantic rules; (2) generate a read-only collision report over representative existing data; (3) define dual-version lookup and conflict handling; (4) approve a backfill/re-index and rollback plan; (5) only then activate the new normalizer and KMS fingerprints. A failed or ambiguous collision must be quarantined for review, not auto-merged.

This audit is documentation only. No production data was queried or changed, and no runtime, schema, migration or index was modified.


## 20. Recommended compatibility-first v0.2 profile — decision requested

**Status: recommendation only; owner approval required.**

The section 18 policy is a cleaner long-term semantic model but changes existing DII identity semantics. To avoid introducing account-matching and duplicate-detection changes as part of the KMS work, the recommended first v0.2 profile is compatibility-first:

- **Email:** retain DII's current edge-trim + lowercase-entire-address behavior for the first version, but close the known control-character and malformed-Unicode gaps and pin exact validation/byte limits. Do not introduce IDNA conversion, EAI or local-part case preservation in this same change. Those can be considered in a later identifier-normalization version after a collision report and migration plan.
- **Display name:** retain DII's current edge trim, prohibited-control rejection, internal-whitespace preservation and 1–100 UTF-16-code-unit bound for the first version. Pin Unicode scalar validation and UTF-8 encoding behavior; defer NFC until a separate versioned decision and collision analysis.
- **Tenant/client/request references:** preserve exact existing values and case. Before constraining to ASCII, inventory actual issued IDs and authenticated principal bindings; do not retroactively reject identifiers that are already valid in deployed systems.
- **Phone:** use an explicit international number or an explicit region supplied by the caller; pin a numbering-plan library and metadata version. Never infer the region from server location.
- **Government ID and provider subject:** require issuer/jurisdiction components in the data model and frame; do not apply generic value normalization.

This recommendation reduces avoidable v0.1→v0.2 semantic drift while still making the byte protocol deterministic. It does not claim the existing email policy is ideal; it treats identity normalization changes and cryptographic key migration as separate changes with separate risk reviews.

**Owner decision required:** approve the compatibility-first profile as the v0.2 baseline, or explicitly choose the section 18 semantic changes and accept the need for a read-only collision assessment before implementation. Until then, neither profile is normative and no handler integration is safe.


## 21. Owner-approved compatibility-first v0.2 baseline — 2026-12-18

**Status: APPROVED BASELINE.** The project owner explicitly approved the compatibility-first normalization profile as the shared DII/MAS registration v0.2 baseline. This supersedes the pending-decision wording in section 20. It does not approve production activation or deployment.

### Normative v0.2 registration normalization

1. **Input validity and Unicode:** all string fields must be valid Unicode scalar sequences. Reject unpaired UTF-16 surrogates before normalization or UTF-8 encoding. Reject C0 controls (U+0000–U+001F) and DEL (U+007F) in email and displayName before trimming. Do not silently repair malformed strings.
2. **Email:** apply ECMAScript-compatible edge trimming, then ECMAScript default Unicode toLowerCase() to the entire address (local part and domain), preserving the established DII behavior. After normalization, require 1–254 UTF-16 code units and the existing DII address-shape predicate ^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$. Also enforce the overall 4096-byte canonical-frame ceiling. v0.2 does not add IDNA conversion, EAI, local-part case preservation, NFC or NFKC.
3. **Display name:** reject C0 controls and DEL before trimming; apply ECMAScript-compatible edge trimming; preserve internal whitespace, case and the original Unicode scalar sequence; do not apply NFC/NFKC. Require 1–100 UTF-16 code units after trimming. UTF-8 byte length is measured after this normalization and bounded by the canonical-frame ceiling.
4. **tenantId, clientId and registrationRequestRef:** use authenticated tenant/client scope and the validated request reference; preserve exact string value and case. Do not add a new ASCII-only grammar or silently trim/case-fold existing identifiers in v0.2. Reject malformed Unicode scalar sequences. Existing authority-specific validators remain applicable.
5. **Canonical framing:** retain the implemented DII-MAS-REGISTRATION NUL v0.2 NUL domain/version prefix and ordered field IDs 1–5 with uint16-big-endian field ID, uint32-big-endian UTF-8 byte length and exact normalized UTF-8 bytes. Unknown fields are rejected. Total frame size must not exceed 4096 bytes.
6. **Determinism:** the shared contract defines ECMAScript trim/lowercase semantics, not locale-sensitive transformations. Both implementations must pass the same raw-input → normalized-value → canonical-byte fixtures. Runtime/Unicode upgrades must run the full conformance suite; any changed output requires a new protocol decision and version rather than silently updating vectors.
7. **Secrets and logging:** passwords, password verifiers, MFA secrets, bearer tokens, signatures, MAC keys and other authentication secrets are excluded. Never log raw identifiers, canonical frames, request secrets or MAC inputs.

### Explicitly deferred identity identifier profiles

This registration baseline does not define a generic normalizer for phone, government ID or provider subject. Those identifier types require separately versioned typed components and issuer/jurisdiction semantics. Do not use the current candidate three-field identifier fingerprint frame for government IDs or provider subjects until its schema is extended and approved. Phone normalization must never infer a country from server location.

### Compatibility and migration boundary

The compatibility-first profile intentionally retains DII's current email and display-name semantics while closing malformed-Unicode and prohibited-control gaps. It does not retroactively reinterpret v0.1 records, alter existing identity values, or authorize data backfill, re-indexing, dual-read activation or identity merging. Before runtime activation, add shared acceptance/rejection vectors, assess tightened validation against existing clients, and define versioned request handling and rollback. Any collision or ambiguous identity match must be quarantined for review, never auto-merged.

### Implementation sequence

- Publish the same normative profile and fixtures in DII and MAS.
- Add cross-language raw-input, normalized-value, rejection and canonical-byte vectors; run DII and MAS conformance tests.
- Correct the DII normalizer's malformed-Unicode/control-character gaps only behind the explicit v0.2 contract; preserve v0.1 behavior.
- Make the DII state-authority boundary derive canonical bytes and KMS MACs itself. Reject caller-authored digest/fingerprint authority fields.
- Integrate MAS only as a consumer of the shared protocol; MAS does not receive DII KMS material or permissions.
- Add exact-retry, changed-content conflict, tenant/client isolation, historical-key lookup and KMS-failure tests before any runtime activation.

This owner approval authorizes branch-only documentation, fixtures, tests and implementation consistent with this profile. It does not authorize merges, production deployment/cutover, AWS provisioning, KMS key creation, IAM changes or production data modification.
