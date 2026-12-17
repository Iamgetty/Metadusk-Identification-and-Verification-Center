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
