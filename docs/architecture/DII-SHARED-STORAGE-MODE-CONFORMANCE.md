# DII shared storage-mode conformance gate

**Contract version:** 1.0.0  
**Status:** evaluator implemented; no storage mode is thereby qualified.

## Why this gate exists

DII has three independent customer storage choices—standalone/no connected database, customer-owned storage, and Metadusk MIS—and two independent identity-authority profiles—delegated and first-party. Storage choice must not reduce identity capability or assurance. The shared suite therefore requires the same conformance checks for every storage/authority combination.

## Required matrix

The evaluator requires all six cells:

| Storage mode | Delegated authority | First-party authority |
|---|---:|---:|
| Standalone | Required | Required |
| Customer-owned | Required | Required |
| Metadusk MIS | Required | Required |

The required checks are registration, proofing, authentication, lifecycle, MFA enrollment/challenge/recovery, session validation/expiry/revocation, OAuth/OIDC state and consent, audit/history, privacy export/deletion, tenant isolation, abuse controls, signing and key rotation.

## Evaluator semantics

`evaluateDiiStorageModeParity(reports)` accepts six cell reports using this versioned shape:

- `storageMode`: `standalone`, `customer-owned`, or `metadusk-mis`;
- `identityAuthority`: `delegated` or `first-party`;
- `contractVersion`: exactly `1.0.0`;
- `checks`: one result for every required check ID, with `passed: true`.

Missing cells, missing checks, duplicate cells/checks, unsupported modes, contract-version mismatches or any failed check make the overall result `not-passed`. The report contains only safe check IDs and aggregate outcomes; it does not echo tenant IDs, credentials, provider errors or arbitrary report fields.

## Critical limitation

A `parity-suite-passed` result means only that the supplied reports are complete and all declared checks passed. The evaluator does not authenticate report provenance or execute provider tests itself. It **always** returns `productionQualified: false`. Production qualification remains a separate release decision requiring exact-head CI evidence, independently verified synthetic test execution, security review and operational qualification for the selected mode. Never treat a hand-authored JSON report as production evidence.

## Current implementation status

This batch adds the shared, mode-neutral evaluator and unit tests. Existing granular provider conformance runners remain responsible for executing their respective real synthetic checks. The next integration step is to adapt those runners to emit this shared contract and execute the matrix against each available mode. MIS and standalone remain unqualified until their real adapters satisfy the same checks.
