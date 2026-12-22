# DII trusted MAS subject-link authorization

## Purpose

The MAS subject-reference registry does not infer a DII organisation from a MAS tenant identifier, email address, client identifier, or caller-supplied organisation ID. A tenant-to-organisation binding must exist before a MAS subject can be linked to a DII identity or service identity.

## Trust chain

1. A DII organisation owner or admin establishes a tenant-to-organisation binding through `PostgresMasTenantOrganisationRegistry.bind`.
2. The operation requires an injected `verifyBindingEvidence` authority to verify the exact MAS tenant, configured MAS authority, DII organisation, actor and evidence reference. The registry independently verifies that the organisation and owner are active and that the actor is an active owner/admin.
3. `PostgresMasSubjectReferenceRegistry.link` calls the composed trusted authorizer. It resolves the durable tenant binding, checks the actor's active owner/admin membership, checks the target identity's active membership or the service identity's active organisation, and asks the injected evidence verifier to validate the exact subject-to-principal assertion.
4. The subject registry independently rechecks active principal and actor records inside its own transaction and writes the mapping and audit event atomically.
5. Revocation requires an active owner/admin in the same bound organisation and is audited by the subject registry.

## Required production adapters

The following are mandatory external trust roots, not test defaults:

- `verifyBindingEvidence`: independently verifies that the MAS tenant is controlled by or legitimately assigned to the DII organisation for the configured MAS authority.
- `evidenceVerifier.verifyMasSubjectLink`: independently verifies that the exact opaque MAS subject reference belongs to the selected DII identity or service identity under that tenant and authority.
- Both adapters must implement `healthCheck()`, fail closed on unavailable or stale evidence, and must not treat email equality, a user-supplied claim, an unverified upload, or a registration response as proof.

The repository does not contain a production implementation of either external verifier. The persistence factory does not create permissive callbacks when they are absent. Subject linking and tenant binding remain unavailable until the adapters are supplied and qualified.

## Tenant binding recovery

The tenant/authority tuple is unique. A revoked or conflicting binding cannot be silently replaced by an upsert. Recovery requires a separately reviewed migration/administrative workflow and new evidence. This avoids tenant reassignment through replay or routine bind calls.

## Security posture

No authority, issuer, audience, token algorithm, lifetime, signing key or revocation contract is inferred here. This document does not enable customer authentication or production release.

The tenant-binding and subject-link verifiers must be independently operated or otherwise rooted in an independently verifiable MAS authority. A module that merely returns `true`, trusts the caller's assertion, or reads the same DII database it is supposed to validate is not an independent trust source.

## Current disposition — 2026-12-22

The PostgreSQL registries, signed MAS authorization exchange, gated listener and tenant/client-scoped registration authorization are merged in DII mainline. The external tenant-binding and subject-link verifiers are still not connected or qualified. No launch or profile qualification is claimed. The strict USD 0.00 incremental-cost gate and independent billing evidence remain separate requirements.
