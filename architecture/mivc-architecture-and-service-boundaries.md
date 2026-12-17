# MIVC architecture and service boundaries

## 1. Platform model

Metadusk Identity & Verification Center (MIVC) is the parent platform and engineering domain for seven specialist services. This repository is the canonical MIVC workspace and owns shared architecture, governance, service boundaries, contracts and release alignment. It is not a monolithic runtime.

**All seven services are peers and must be located directly under `services/`.** DII and MTS are two of those seven services; they are not parent folders for the other services.

## 2. Directory structure

```text
services/
├── digital-identity-infrastructure/
├── metadusk-trust-services/
├── identity-governance-and-administration/
├── identity-intelligence-services/
├── digital-credential-services/
├── privacy-and-consent-services/
└── digital-signature-and-trust-transactions/
```

Each service directory is an ordinary directory in this repository, not a nested Git repository or submodule.

## 3. The seven MIVC services

1. **Digital Identity Infrastructure (DII / Metadusk Identity):** identity authority, identity lifecycle, proofing/verification decisions, organizations, authorization policy, identity-side application and federation contracts. Authentication credentials, MFA factors, challenges, sessions, refresh tokens, token issuance/validation/revocation and JWKS belong to the separate Metadusk Authentication System (MAS) contract. Service boundary: `services/digital-identity-infrastructure`. Existing runtime remains at `apps/identity-core`.
2. **Metadusk Trust Services (MTS):** verification catalogue and orchestration, provider adapters, document/evidence workflows, biometrics, screening and transaction trust. Service boundary: `services/metadusk-trust-services`. Existing runtime remains at `apps/verification`.
3. **Identity Governance and Administration:** provisioning, deprovisioning, access reviews, roles, entitlements and lifecycle governance. Workspace: `services/identity-governance-and-administration`. Planned.
4. **Identity Intelligence Services:** duplicate/synthetic identity signals, anomaly detection and relationship intelligence. Workspace: `services/identity-intelligence-services`. Planned.
5. **Digital Credential Services:** credential issuance, presentation, validation, exchange, status and revocation. Workspace: `services/digital-credential-services`. Planned.
6. **Privacy and Consent Services:** privacy preferences, consent lifecycle and data-sharing permissions. Workspace: `services/privacy-and-consent-services`. Planned.
7. **Digital Signature and Trust Transactions:** digital signatures, digital seals, timestamps, signing workflows, signature validation and trust-transaction evidence. Workspace: `services/digital-signature-and-trust-transactions`. Planned.

The five planned workspaces are structural placeholders. Their presence does not mean implementation has started or that they are operational or production-ready.

## 4. Runtime and operating-context boundaries

DII and MTS have distinct data-ownership and persistence boundaries.

### Digital Identity Infrastructure (DII)

DII must operate without requiring a database. A customer may optionally connect a database that the customer owns and controls; that integration is not a DII prerequisite and does not imply a Metadusk-owned database.

- Database-free/delegated mode uses explicit customer identity, session and metadata authority contracts where those capabilities require authoritative state.
- Optional customer-database mode is enabled only when a customer deliberately configures its own database integration.
- Development/test persistence adapters are optional and explicitly selected.
- A failed customer authority must not silently fall back to process-local state or Metadusk-owned persistence.
- Every stateful capability must document its authority, consistency, expiry, revocation, replay and outage semantics.
- Do not introduce Redis, KV, D1, DynamoDB, object storage, queues, local files or another hidden store as an unapproved substitute.

### Metadusk Trust Services (MTS)

MTS remains database-free and processes verification requests transiently. It must not retain customer identity records, credentials, sessions, MFA secrets, evidence, raw provider payloads, screening results or transaction payloads. Customers own durable attempts, correlation, retention, deletion, audit, appeals and final business decisions.

The historical first-party-versus-customer-installed wording must not be interpreted as making a Metadusk-owned database mandatory for DII. The controlling detailed contract is [DII and MTS Database Ownership and Operating Modes](../docs/architecture/DII-MTS-DATABASE-OWNERSHIP-AND-OPERATING-MODES.md).

## 5. Cross-service contracts

Before services integrate, define and version explicit contracts for identity and subject identifiers; authentication and assurance context; credential formats and lifecycle; verification outcomes and evidence references; consent and privacy decisions; signing requests and verification results; audit event shape and correlation identifiers; and error semantics, compatibility and deprecation.

Do not share private keys, password material, session secrets or other sensitive state through shared packages or cross-service contracts.

## 6. Security and delivery rules

- Keep every service headless and API-first; no mandatory dashboard or frontend.
- Keep provider integrations replaceable and provider-neutral.
- Customer-installed deployments remain database-free and stateless.
- Do not introduce mandatory persistence for customer-installed mode.
- Use least-privilege service identities and scoped credentials.
- Validate inputs at trust boundaries and keep secrets out of source control, logs and client bundles.
- Treat security-critical dependency failures as unavailable; do not silently downgrade.
- Define data ownership, retention, deletion and revocation semantics for every stateful capability.
- Keep each service's code, tests, API contracts, documentation and release evidence within its own direct child directory under `services/`.
- Use feature branches and pull requests. Run relevant tests before merge.
- Do not merge or deploy without explicit approval.
- Mark planned, partial, disabled, staging-only and production-ready capabilities accurately.

## 7. Owner-directed DII first-party state-authority boundary — 2026-12-17

The owner has approved in principle a separately operated Metadusk durable identity-state service for DII standalone + first-party identity only. DII Identity Core itself remains database-free and must call the service through a narrow, versioned, authenticated API; it must not embed or directly connect to the service's database.

DII remains the logical identity authority and owns identity policy/lifecycle decisions. The separate service is the durable transactional state authority for that profile, not a second customer-facing IdP. It must not store MAS credentials, MFA factors, sessions, refresh tokens, private signing keys, raw proofing evidence or MTS provider payloads. MAS remains the authentication authority. MIS remains storage-only and cannot replace the identity-state service.

This is a scoped owner-approved amendment to the former no-fourth-authority rule. It does not create a fourth customer storage mode, change delegated/customer-owned database modes, or weaken MTS's zero-database boundary. No cloud product, database engine, account, region, network, endpoint, schema, IAM, secret, infrastructure, implementation or deployment is selected or authorized. See [the first-party durable identity authority ADR](../docs/architecture/ADR-DII-FIRST-PARTY-DURABLE-IDENTITY-AUTHORITY.md).
