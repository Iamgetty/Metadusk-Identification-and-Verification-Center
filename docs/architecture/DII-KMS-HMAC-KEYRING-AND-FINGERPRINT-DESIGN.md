# DII KMS HMAC keyring and fingerprint design

**Status:** Owner-approved cryptographic direction; branch implementation only.  
**Approval:** 2026-12-18  
**Scope:** DII registration request binding and DII identity-identifier indexing for standalone + first-party DII.  
**AWS region:** `eu-north-1`  
**Key spec:** `HMAC_256`  
**KMS MAC algorithm:** `HMAC_SHA_256`

## 1. Decision

DII uses AWS KMS HMAC keys for two distinct purposes:

1. **Registration request MAC** — keyed binding of the versioned, credential-free DII/MAS registration canonical bytes. The database's existing `request_digest` field stores the 32-byte MAC as 64 lowercase hexadecimal characters; `digest_key_version` identifies the logical key version. The field name is retained for compatibility, but its semantics are a keyed HMAC, never an unkeyed digest.
2. **Identifier fingerprint** — keyed lookup fingerprint for normalized identifiers (email, phone, government identifier or provider subject). The existing `fingerprint_key_version` identifies the logical key version, and the 32-byte MAC is stored as 64 lowercase hexadecimal characters.

Use **separate KMS keys** for registration and identifier purposes. Domain separation is also mandatory in the message framing. Do not reuse one key for both purposes.

## 2. Authority and call boundary

- KMS GenerateMac/VerifyMac calls are made by the separately operated DII identity-state-authority Lambda, not by a caller-supplied client, DII Identity Core, MAS, or browser.
- The state-authority runtime role receives only `kms:GenerateMac` and `kms:VerifyMac` on the exact approved HMAC key ARNs. It receives no key administration, create, schedule deletion, policy mutation, or rotation permissions.
- KMS key policies trust only the state-authority runtime role for MAC operations. No broad account-principal or wildcard key grants.
- The DII Identity Core remains database-free and calls the private IAM-authenticated state API. It never receives key material or KMS administrative capability.
- The MAS request remains credential-free. Passwords, password verifiers, MFA secrets, tokens and signing keys must never be included in canonical bytes or fingerprint inputs.
- KMS keys are symmetric HMAC keys with `KeySpec=HMAC_256` and `KeyUsage=GENERATE_VERIFY_MAC`. The AWS SDK command algorithm is `HMAC_SHA_256`.

## 3. Keyring and version model

Runtime configuration maps each purpose to an active logical version and a set of retained versions:

- `registration`: active version plus historical version-to-key-ARN mappings.
- `identifier`: active version plus historical version-to-key-ARN mappings.

Only exact KMS key ARNs in `eu-north-1` are accepted. A version label is non-secret metadata, not a key or alias. Never accept a KMS KeyId/ARN supplied by an API request or database row; resolve the stored version through the trusted runtime keyring.

The branch provider implements the allow-listed keyring, active-version generation, historical-version verification and fail-closed handling for missing versions. KMS MAC comparison is delegated to `VerifyMac`; application code must not compare MACs with ordinary string equality.

## 4. Message framing

### Registration request

Use the exact canonical bytes from the jointly approved DII/MAS v0.2 registration protocol. The canonicalization proposal is not yet normative: email/display-name Unicode semantics and golden vectors remain open. Do not wire request-MAC generation into registration until those protocol decisions and vectors are approved.

The registration MAC covers tenant, client, registration reference and every DII-idempotent identity attribute. It excludes authentication secrets and transport-specific headers. A retry with the same tuple and canonical bytes must produce the same MAC under the same key version; changed canonical bytes must conflict.

### Identifier fingerprint

Fingerprint input must be a deterministic, typed, length-prefixed UTF-8 frame with a purpose/version domain prefix. It must include tenant ID and identifier type before the normalized identifier bytes. This prevents cross-tenant and cross-type equality leakage. Identifier normalization remains owned by the versioned DII identity contract; the KMS provider does not trim, lowercase, normalize Unicode or infer identifier semantics.

The exact frame and Unicode normalization vectors must be frozen before production use. Do not MAC raw, unvalidated request strings.

## 5. Rotation and recovery

- Generate new fingerprints with the active identifier key version.
- During rotation, retain old keys and keyring mappings so lookups can calculate/verify against every still-supported version. Backfill new-version fingerprints in controlled batches, preserving uniqueness and tenant isolation.
- Registration retries must verify using the key version stored with the existing registration request. New registrations use the active registration key version.
- Do not disable or schedule deletion of an old key until all registration records and identifier-index rows that depend on it have passed an independently verified migration/retention gate.
- Missing, disabled, inaccessible or mismatched key versions fail closed. Never fall back to SHA-256, plaintext lookup, a different key, or an unkeyed digest.
- Key loss is an availability/security incident; recovery requires KMS key durability and tested backup/restore/rotation procedures. Key material is never exported.

## 6. Implementation and infrastructure boundary

The feature branch contains a small AWS SDK KMS MAC provider with injectable client, strict purpose-separated keyring validation, HMAC-SHA-256 generation, historical-version verification and unit tests using a fake client. It contains no key material and does not create AWS resources.

**Not yet done:** KMS keys, aliases, key policies, Lambda IAM permissions, runtime keyring values, handler integration, registration canonical-byte implementation, identifier frame implementation, production data re-fingerprinting, or deployment.

Those infrastructure and runtime activation steps require separate approval. No KMS key has been created and no AWS account configuration has been changed by this work.

## 7. Required qualification before activation

1. Approve the normative DII/MAS v0.2 canonicalization rules and shared golden vectors.
2. Freeze identifier normalization and fingerprint framing vectors.
3. Add state-authority integration tests proving GenerateMac/VerifyMac behavior, version rotation, tenant separation, identifier-type separation, exact retries and changed-content conflicts.
4. Prove missing/disabled keys and KMS permission failures fail closed without fallback.
5. Review least-privilege key policies and runtime IAM policy; synthesize and review the infrastructure diff.
6. Qualify historical-row re-fingerprinting, dual-version lookup, uniqueness conflicts and rollback.
7. Complete real AWS KMS integration tests in a separately approved non-production environment before production activation.

\n## 8. Candidate identifier fingerprint frame and rotation lookup\n\nA branch-only candidate encoder and shared fixture are added at:\n\n- `services/identity-state-authority/src/identifier-fingerprint-v1.mjs`\n- `docs/architecture/fixtures/dii-identifier-fingerprint-v1-candidate.json`\n\nThe candidate frame prefix is `DII-IDENTIFIER-FINGERPRINT\0v1\0`. Its ordered fields are tenant ID, one of the schema's four identifier types (`email`, `phone`, `government_id`, `provider_subject`), and the identifier value. Each field uses a uint16 big-endian field ID, uint32 big-endian UTF-8 byte length, and UTF-8 bytes. The encoder rejects empty values, unknown fields/types, malformed UTF-16 and frames larger than 4096 bytes. It performs no normalization. The fixture includes one deterministic vector per supported type.\n\n**This is candidate framing, not an approved identity normalization contract or normative cross-service protocol.** Email case/Unicode rules, phone canonicalization, government-ID semantics, provider-subject issuer binding and tenant/client identifier syntax remain unapproved. Do not connect this encoder to request handlers or production lookup.\n\nFor rotation lookup, a value must be fingerprinted once for each retained identifier-key version that may still exist in the index. `VerifyMac` cannot discover an unknown stored MAC; the authority computes version-specific MACs with `GenerateMac` for each trusted retained version, then queries the index by (tenant, type, key version, fingerprint). The provider now permits an explicit *logical version* selection while resolving the ARN only from its trusted keyring, and exposes the retained version labels. The branch helper generates the full versioned fingerprint set and fails closed if any retained-version KMS operation fails. It accepts no caller-supplied ARN.\n\nA rotation must retain all versions needed by live index rows, backfill new-version rows under uniqueness constraints, verify lookup coverage, and only then retire old versions through a separately approved operational process. This branch code does not perform database re-indexing or alter the handler.\n

## 9. Current handler trust-boundary gap — integration blocker

A source audit of the current state-authority handler confirms that `validateRegistration()` still accepts `requestDigest` and `digestKeyVersion` from its request body, and `validateIdentifierFingerprints()` accepts caller-supplied `type`, `keyVersion` and `fingerprint` values after format validation. The handler does not yet call the KMS provider or the candidate framing helpers.

These values are therefore not yet authoritative KMS outputs. Format validation alone does not prove that a fingerprint was generated by the approved DII key, that a key version belongs to the trusted keyring, or that the request digest binds the canonical registration attributes. The handler must not treat caller-provided MACs/fingerprints as trusted in a production activation.

Before integration:
1. Derive the registration frame from the authenticated tenant/client scope and validated request fields inside the trusted state-authority boundary; generate the registration MAC there.
2. Derive identifier frames inside that same boundary from the approved normalized identifier values; generate fingerprints for the required retained key versions there.
3. Resolve all key versions only through the trusted runtime keyring. Never accept caller-provided KMS ARNs or arbitrary version labels as proof of key ownership.
4. Keep the client request free of caller-authored digest/fingerprint authority fields, or explicitly reject them under a versioned request contract.
5. Add integration tests for tenant/type separation, exact retries, changed-content conflict, historical-version lookup, KMS failure and absence of fallback.

This is a recorded source-level blocker, not a handler change. The current candidate encoders remain unconnected and normalization remains unapproved.
