# DII launch implementation baseline — 2026-12-25

## Purpose

This document reconciles the launch-critical implementation sequence with the latest read-only launch checkpoint. It does not authorize production deployment, provider activation, route changes, secret or key changes, customer traffic, or changes to MTS.

## Governing launch scope

The 2026-12-25 launch-state refresh must be read together with the owner-approved identity-authority contract and current finalization roadmap. DII is itself a first-party identity-provider and identity-authority platform; it is not a mandatory adapter to a customer OIDC provider. In first-party mode, DII owns identity records/lifecycle, proofing decisions, organisation relationships and authorization policy. MAS remains an independent authentication product that integrates with DII for authentication mechanisms, authenticators, MFA/recovery, sessions/revocation and token services. MAS is not part of DII and remains independently operable for external customers.

DII itself remains database-free. Its three customer-facing storage choices (standalone, customer-owned database, and optional MIS) remain distinct from the optional DII State Authority technical arrangement. Customer-delegated identity is a separate supported authority model, not the default launch assumption. External OIDC providers are optional federation/SSO integrations, not prerequisites for first-party DII identity. Do not introduce DII-owned persistence, process-local durable substitutes, or an implicit State Authority dependency.

TradeMate onboarding and MTS verification activation remain separate workstreams; neither changes DII's first-party identity-provider boundary.

## Storage terminology and conformance matrix

There are **three customer-facing storage choices**:

1. Standalone (no customer database and no MIS).
2. Customer-owned database.
3. Metadusk Identity Storage (MIS), separately operated and optional per customer.

The separately operated DII State Authority is an **explicit opt-in technical state arrangement**, not a fourth customer-facing storage choice and never a hidden standalone dependency.

Where the broader architecture qualification program includes both identity-authority models (first-party and delegated) and all four technical arrangements (the three customer-facing choices plus explicit State Authority), that is an **eight-profile technical conformance matrix**. It must not be described as six profiles. Conversely, the customer-facing storage catalogue remains three choices. These are different counts describing different dimensions.

The first-party, database-free profile is one profile in the broader eight-profile technical conformance matrix; its qualification does not qualify the other seven profiles or imply their readiness.

## Ownership boundaries

- DII owns identity infrastructure and the identity/authorization decisions within the selected authority model.
- In first-party mode, DII is the identity authority; MAS is a separate authentication service integrated through an explicit, versioned and authenticated contract.
- In delegated mode, the customer retains authority over its identities and lifecycle through its selected adapter/provider.
- MIS remains an independent, optional storage product. It is not a DII database and is not a universal dependency of standalone or customer-owned-storage deployments.
- MTS remains separate. This release does not activate MTS proofing or modify MTS resources.

## Implementation batches

### Batch 0 — Architecture baseline and scope reconciliation
- Use this document as the release-scope index for DII's first-party identity-provider launch while preserving the separately supported delegated model.
- Keep the three customer-facing storage choices distinct from the optional State Authority technical arrangement.
- Keep the broader eight-profile qualification program distinct from initial-release qualification.
- Do not reopen completed customer-owned provider qualification without concrete regression evidence.
- Do not treat historical State Authority inventory or legacy bindings as authorization to provision or activate that arrangement.

### Batch 1 — First-party DII and MAS integration qualification
- Qualify DII's first-party identity-authority behavior against the owner-approved contract and exact reviewed immutable image.
- Qualify the separate MAS integration for authenticated principal/context binding, tenant/client/subject binding, assurance, authentication time, session status, token/JWKS verification, revocation and fail-closed behavior.
- Verify DII does not store MAS passwords, password verifiers, MFA seeds, recovery secrets, refresh tokens or MAS signing keys.
- Do not create `metadusk/dii/production/provider-config` or require an external OIDC provider for first-party DII. External IdP federation remains optional and separately selected.
- Do not substitute examples, mocks, process-local durable state, or an implicit State Authority dependency.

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
- Confirm least-privilege access and tenant isolation for the first-party DII/MAS profile; assess delegated profiles separately.
- Record accepted findings and remediation evidence.

### Batch 5 — Controlled production deployment
- Obtain explicit approval for the exact image digest and configuration.
- Deploy only the approved DII release to the existing private runtime.
- Verify health, readiness, DII OIDC discovery/provider endpoints, MAS authentication-context integration, signer verification and rollback readiness.
- No traffic or public route activation is implied.

### Batch 6 — DII-only route and traffic activation
- Obtain separate scoped authorization for DII-only tunnel/VPC Service route activation and customer traffic.
- Verify the DII origin end to end.
- Preserve MTS bindings, routes, tunnel and runtime unchanged.

### Batch 7 — Broader product qualification
- Separately qualify delegated authority, remaining storage choices, MIS, MTS proofing integration, explicit State Authority (if selected), and all remaining authority/storage profiles.
- Run the agreed conformance matrix and independent security/privacy review for each profile.
- Do not represent broader profile work as complete based only on first-party DII qualification.

## Completion and evidence rules

A batch is complete only when its stated acceptance evidence exists at the exact reviewed source/configuration/image revision. Documentation, mocks, unit tests, successful CI, a healthy tunnel, or an image scan alone do not establish live provider qualification or production readiness.

No production deployment, infrastructure mutation, secret/key change, route change, customer traffic activation, or MTS mutation is authorized by this baseline.
