# Documentation map

This directory contains DII/product architecture, launch, operations, security, privacy and release documentation. Use this index to find the current source of truth before relying on a dated record. The repository-root `architecture/` and `governance/` folders contain MIVC-wide service-boundary and consolidation material; `docs/architecture/` contains DII-specific architecture decisions and contracts.

## Current decision and implementation paths

- [Architecture decisions](architecture/): cross-service boundaries and approved architecture decisions. ADRs are the authority for design decisions; implementation and release status must be checked against current code and launch evidence.
- [DII launch](launch/README.md): one canonical first-party launch path, with older gap registers and dated proposals clearly identified as historical snapshots.
- [Installation modes](installation/DII-INSTALLATION-MODES.md): four customer-facing options—Standalone, Customer Database, Metadusk MIS and Delegated Customer Identity. The first-party State Authority is an internal durable-state component, not a separate customer option.
- [Commercial plans](commercial/): entitlements, plan definitions and commercial availability.
- [Operations](operations/): runtime procedures, current implementation baseline, qualification and controlled-release procedures.
- [Security](security/): security boundaries, trust profiles, key operations and incident response.
- [Privacy](privacy/): data flows, retention, deletion and privacy assessment materials.
- [Providers](providers/): customer-provider adapters and protocols.
- [Integration](integration/): optional integrations such as MIS. Optional integrations are not first-party DII launch dependencies unless the canonical launch path explicitly says otherwise.
- [Deployment](deployment/): deployment profiles and staging procedures.
- [Verification platform](verification-platform/): MIVC verification-platform contracts and release gates.
- [Legal](legal/): policy drafts and legal review material; drafts are not approvals.
- [Audits](audits/) and [release evidence](release/): dated evidence records. These are snapshots, not evergreen architecture instructions.

## DII implementation source

DII runtime-specific API, account lifecycle, OAuth/OIDC and service-identity notes live beside the implementation in [apps/identity-core/docs](../apps/identity-core/docs/README.md). The application source is under `apps/identity-core/src`, State Authority Worker source under `apps/identity-core/cloudflare`, runtime adapters under `apps/identity-core/adapters`, deployment assets under `apps/identity-core/deploy`, and tests under `apps/identity-core/test`.

## Documentation rules

1. Keep one active canonical launch runbook: [DII canonical first-party launch path](launch/DII-CANONICAL-LAUNCH-PATH.md).
2. Put cross-service decisions in `docs/architecture`; keep implementation-specific runbooks beside the owning application.
3. Put dated snapshots in their subject folder and state their date/status in the document title or opening metadata.
4. Do not create duplicate copies of the same runbook in multiple folders. Link to the canonical file instead.
5. Mark superseded instructions explicitly; do not silently delete evidence or historical decisions.
6. Keep customer installation modes, identity-authority choices and storage choices distinct. Do not infer one from another.
