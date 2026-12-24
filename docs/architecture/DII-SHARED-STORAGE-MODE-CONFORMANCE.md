# DII shared storage-mode conformance gate

**Contract version:** 1.0.0  
**Status:** eight-cell evaluator implemented; no storage/state arrangement is thereby qualified.

## Why this gate exists

DII has four independent technical storage/state arrangements—standalone/no connected database, customer-owned storage, Metadusk MIS, and optional DII State Authority—and two independent identity-authority profiles—delegated and first-party. Storage choice must not reduce identity capability or assurance. The shared suite therefore requires identical conformance checks for every storage/authority combination.

DII State Authority is a distinct opt-in arrangement. It is not a hidden standalone dependency, a default provider, or a fallback for customer-owned storage or MIS. Its synthetic signer/audit-witness qualification proves only that the isolated signing and witness path works.

## Required matrix

The evaluator requires all eight cells:

| Storage/state arrangement | Delegated authority | First-party authority |
|---|---:|---:|
| Standalone | Required | Required |
| Customer-owned | Required | Required |
| Metadusk MIS | Required | Required |
| DII State Authority (opt-in) | Required | Required |

The 18 required checks are registration, proofing, authentication, lifecycle, MFA enrollment/challenge/recovery, session validation/expiry/revocation, OAuth/OIDC state and consent, audit/history, privacy export/deletion, tenant isolation, abuse controls, signing and key rotation. This yields 144 profile/check combinations.

## Evaluator contract

`evaluateDiiStorageModeParity(reports)` accepts eight cell reports using this versioned shape:

- `storageMode`: `standalone`, `customer-owned`, `metadusk-mis`, or `dii-state-authority`;
- `identityAuthority`: `delegated` or `first-party`;
- `contractVersion`: exactly `1.0.0`;
- `checks`: one result for every required check ID, with `passed: true`.

Missing cells, missing checks, duplicate cells/checks, unsupported modes, contract-version mismatches or any failed check make the overall result `not-passed`. The report contains only safe check IDs and aggregate outcomes; it does not echo tenant IDs, credentials, provider errors or arbitrary report fields.

## Critical limitation

A `parity-suite-passed` result means only that the supplied reports are complete and all declared checks passed. The evaluator does not authenticate report provenance or execute provider tests itself. It **always** returns `productionQualified: false`. Production qualification remains a separate release decision requiring exact-head CI evidence, independently verified synthetic test execution, security review and operational qualification for the selected profile. Never treat a hand-authored JSON report as production evidence.

## Current implementation status

The evaluator and process-backed runner infrastructure exist, but the repository's current gap register records missing executable coverage and incomplete normalized mappings. The existence of an eight-cell evaluator, CLI, synthetic qualification or individual provider tests does not mean all eight real profiles have executed the same 18 checks. Each profile must use its actual configured provider path and retain independently verifiable run provenance. No profile is qualified merely because another profile or the isolated signer/witness path passed.
