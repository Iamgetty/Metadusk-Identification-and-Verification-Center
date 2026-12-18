# ADR — DII identity-state keyed digest and identifier fingerprint custody

- **Status:** Historical owner-approved cryptographic direction; customer-managed KMS key creation and runtime activation are blocked by the newer 2026-12-18 zero-cost infrastructure policy. See [DII zero-cost infrastructure reassessment](../operations/DII-ZERO-COST-INFRASTRUCTURE-REASSESSMENT-2026-12-18.md).
- **Approval date:** 2026-12-18.
- **Scope:** Standalone + first-party DII state service only.
- **Decision:** AWS KMS HMAC_256 keys with state-authority-only MAC operations.

## Context

The Aurora state schema stores only keyed request digests and keyed identifier fingerprints. It intentionally rejects unkeyed hashes of low-entropy PII. The current API contract requires the caller to supply a 32-byte HMAC output plus a key-version label. That is a safe storage shape, but no approved key custody/rotation system currently exists, and the DII/MAS runtimes must not receive or share a long-lived HMAC key.

## Proposed design

Use AWS KMS HMAC keys, with key material non-exportable and all MAC generation performed inside the DII state-authority Lambda:

- Request binding key: KMS key spec HMAC_256, algorithm HMAC_SHA_256, alias family alias/metadusk/dii/identity-state/request-mac-vN.
- Identifier fingerprint key: separate KMS key spec HMAC_256, algorithm HMAC_SHA_256, alias family alias/metadusk/dii/identity-state/identifier-fingerprint-vN.
- The state-authority Lambda receives only `kms:GenerateMac` and `kms:VerifyMac` permissions for exact approved key ARNs. No DII Identity Core, MAS runtime or customer receives key material or direct KMS permissions.
- The state API accepts canonicalized, credential-free identity attributes and identifier values, computes HMACs internally, and stores only the MAC outputs and key-version labels.
- Identifier MAC input is domain-separated by identifier type and protocol version. Request MAC input is domain-separated and binds tenant, client, registration reference, profile schema version and canonical request bytes.
- The canonicalization contract must be finalized first. The state service must not introduce a second email/display-name normalizer.

## Rotation and retention

KMS HMAC keys do not receive automatic key-material rotation. Rotation therefore requires an explicit versioned procedure:

1. Create a new HMAC key and alias version.
2. Make the new key active for writes.
3. During identifier migration, compute both active and retained-version fingerprints so old records remain discoverable; remove old index entries only after all records are migrated and verified.
4. Retry an existing registration reference using the original stored digest-key version. Retain old request-MAC keys until all idempotency records/tombstones using that version have expired or been irreversibly retired under an approved retention policy.
5. Verify migration counts, uniqueness and tenant isolation before disabling old-key writes.
6. Schedule key deletion only after the retention window and independent security approval.

No automatic KMS key deletion, rotation or alias retargeting is permitted.

## Required implementation and tests

- Versioned canonical request encoding and golden vectors shared by DII and MAS.
- Separate domain-separated request and identifier MAC inputs.
- KMS GenerateMac client with strict key ARN allow-list and output-length validation.
- Key-version metadata in every digest/index record.
- Rotation tests covering dual-read/dual-write, duplicate detection, exact retries across rotation, tombstones and old-key retirement.
- IAM policy tests proving only the state-authority runtime can generate MACs.
- No raw password, password verifier, MFA secret, session token, proofing document, biometric or provider payload enters this service.

## Non-decisions

The owner approved the KMS HMAC_256 design and state-authority custody boundary on 2026-12-18. This does not approve creation of a live KMS key or alias, key policy/IAM deployment, API activation, schema migration, production data re-fingerprinting or production deployment. Those remain separately gated. The branch now contains a KMS MAC provider and fake-client unit tests; handler integration remains blocked on normative canonicalization and fingerprint framing. It does not select MAS persistence. Independent security review remains mandatory.
