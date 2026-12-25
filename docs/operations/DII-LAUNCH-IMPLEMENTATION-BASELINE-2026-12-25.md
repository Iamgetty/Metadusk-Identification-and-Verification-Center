# DII launch implementation baseline — 2026-12-25

## Purpose

This document reconciles the launch-critical implementation sequence with the latest read-only launch checkpoint. It does not authorize production deployment, provider activation, route changes, secret or key changes, customer traffic, or changes to MTS.

## Governing launch scope

The 2026-12-25 launch-state refresh is the current release-scope checkpoint. The initial DII release is bounded to the selected **delegated, database-free profile**. Its live qualification requires the real customer-owned delegated OIDC provider, metadata API, distributed rate limiter, and dedicated signer configuration.

The following are explicitly outside the initial release dependency set: first-party account lifecycle, TradeMate onboarding, MAS integration, and MTS verification activation. They remain separate product/integration workstreams and must not be inserted as prerequisites for this initial release.

DII itself remains database-free. The selected delegated identity authority remains customer-owned. Do not introduce DII-owned persistence, process-local durable substitutes, or an implicit State Authority dependency.

## Storage terminology and conformance matrix

There are **three customer-facing storage choices**:

1. Standalone (no customer database and no MIS).
2. Customer-owned database.
3. Metadusk Identity Storage (MIS), separately operated and optional per customer.

The separately operated DII State Authority is an **explicit opt-in technical state arrangement**, not a fourth customer-facing storage choice and never a hidden standalone dependency.

Where the broader architecture qualification program includes both identity-authority models (first-party and delegated) and all four technical arrangements (the three customer-facing choices plus explicit State Authority), that is an **eight-profile technical conformance matrix**. It must not be described as six profiles. Conversely, the customer-facing storage catalogue remains three choices. These are different counts describing different dimensions.

The initial delegated, database-free release profile is one specific profile; it does not qualify the other seven profiles or imply their readiness.

## Ownership boundaries

- DII owns identity infrastructure and the identity/authorization decisions within the selected authority model.
- In the initial delegated profile, the customer retains authority over its identities and authentication provider.
- MAS remains an independent authentication product and is not a dependency of the initial delegated DII release.
- MIS remains an independent, optional storage product. It is not a DII database and is not a dependency of the initial delegated DII release.
- MTS remains separate. This release does not activate MTS proofing or modify MTS resources.

## Implementation batches

### Batch 0 — Architecture baseline and scope reconciliation
- Use this document as the release-scope index for the initial delegated, database-free launch.
- Keep the three customer-facing storage choices distinct from the optional State Authority technical arrangement.
- Keep the broader eight-profile qualification program distinct from initial-release qualification.
- Do not reopen completed customer-owned provider qualification without concrete regression evidence.
- Do not treat historical State Authority inventory or legacy bindings as authorization to provision or activate that arrangement.

### Batch 1 — Initial delegated provider qualification
- Supply and validate real customer-owned delegated OIDC, metadata API, distributed rate-limiter, and dedicated signer configuration through the approved secret mechanism.
- Verify issuer, audience, tenant binding, endpoint, TLS and public-key agreement without retrieving or exposing secret values.
- Run the provider qualification against the exact reviewed immutable image.
- Do not substitute examples, mocks, process-local state, or the legacy State Authority path.

### Batch 2 — Release artifact and provenance
- Build a new immutable image from the reviewed release-candidate commit.
- Record exact source SHA, image digest, SBOM, scan result and build provenance.
- Verify image signature/provenance before deployment.
- Do not reuse an image built from an earlier commit as evidence for current main.

### Batch 3 — Private runtime readiness
- Verify the existing DII host, container runtime, private interface, listener and readiness state.
- Verify the DII-only private tunnel and VPC Service origin mapping.
- Preserve shared gateway bindings and all MTS services, routes and resources.
- Do not deploy or start/replace production containers in this batch.

### Batch 4 — Security, privacy and operational acceptance
- Complete independent DII security assessment, provider/vendor assurance, privacy/legal review, operational ownership and recovery acceptance.
- Review edge logging/tracing payload minimization and retention.
- Confirm least-privilege access and tenant isolation for the selected delegated profile.
- Record accepted findings and remediation evidence.

### Batch 5 — Controlled production deployment
- Obtain explicit approval for the exact image digest and configuration.
- Deploy only the approved DII release to the existing private runtime.
- Verify health, readiness, OIDC discovery, provider calls, signer verification and rollback readiness.
- No traffic or public route activation is implied.

### Batch 6 — DII-only route and traffic activation
- Obtain separate scoped authorization for DII-only tunnel/VPC Service route activation and customer traffic.
- Verify the DII origin end to end.
- Preserve MTS bindings, routes, tunnel and runtime unchanged.

### Batch 7 — Broader product qualification
- Separately qualify first-party authority, MAS integration, MIS selection, MTS proofing integration, explicit State Authority (if selected), and all remaining storage/authority profiles.
- Run the agreed conformance matrix and independent security/privacy review for each profile.
- Do not represent broader profile work as complete based on the initial delegated release.

## Completion and evidence rules

A batch is complete only when its stated acceptance evidence exists at the exact reviewed source/configuration/image revision. Documentation, mocks, unit tests, successful CI, a healthy tunnel, or an image scan alone do not establish live provider qualification or production readiness.

No production deployment, infrastructure mutation, secret/key change, route change, customer traffic activation, or MTS mutation is authorized by this baseline.
