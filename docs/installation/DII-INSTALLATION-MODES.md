# DII customer installation modes

DII remains the identity provider and identity infrastructure customers install. The four existing customer-facing choices remain intact: **Standalone**, **Customer Database**, **Metadusk MIS**, and **Delegated Customer Identity**. Do not replace or remove Delegated Customer Identity when adding Customer-Hosted DII.

Installation is modelled on independent dimensions so customers can choose the right arrangement without creating a new identity system:

- **Installation mode:** one of the four existing choices above.
- **Hosting location:** Metadusk-hosted or customer-hosted DII. Customer-Hosted DII is a deployment location/topology, not a replacement for Delegated Customer Identity and not a fifth storage mode.
- **Identity authority:** DII remains the identity provider. Delegated Customer Identity is a supported delegated tenant/administration arrangement; it must not make a third-party identity provider a mandatory prerequisite. Optional federation can be added only when a customer explicitly requests it.

The DII Installation Manager orchestrates existing DII configuration generation, preflight, provider qualification, deployment manifests and health checks. It does not introduce another identity provider, duplicate identity runtime, or change the existing backend architecture. Its first read-only plan-builder command is `npm run installation:plan -- --list --json`; it models each of the four modes with both hosting locations and does not yet execute installation or activation.

## DII's native IAM and identity-provider role

DII is the identity and policy authority in first-party mode; MAS is the independent authentication product. DII owns identity records and lifecycle, proofing decisions, organisation relationships and authorization policy. MAS owns credentials/verifiers, authenticators, MFA/recovery, authentication sessions and revocation, token issuance/validation, signing keys and JWKS. DII consumes MAS-authenticated principals through the approved authenticated integration. An external IdP is not required for first-party DII.

External systems such as Google, Microsoft Entra ID, Okta and Auth0 are optional federation connectors only when a customer explicitly requests them. They are never prerequisites for installing or using DII.

Delegated Customer Identity remains available as a distinct customer arrangement. It must be provisioned through DII's own identity-provider capabilities and delegated tenant/administration controls; do not require customers to bring a separate identity provider. Customer-owned systems may integrate with DII through supported APIs and adapters without becoming a prerequisite identity authority.

First-party DII does not own authentication-token issuance or JWKS; those are MAS responsibilities. The DII-to-MAS authentication, session and revocation integration must be implemented and qualified before first-party standalone is called launch-ready or production-qualified.

## 1. Standalone DII — no customer database and no MIS

**Product contract:** standalone is a first-class, full-capability DII deployment choice. It requires neither a customer-owned database nor MIS. It is not a reduced-capability, trial, volatile-only or single-instance product tier. The customer selects this mode as one of the four customer-facing installation options.

**Implementation status:** not yet production-qualified. The existing in-memory runtime is a development/preview implementation only. Its process-local identities, sessions, registries and protocol state are volatile; OAuth/OIDC issuance and JWKS are currently disabled in that runtime. Those are implementation gaps, not approved standalone product limitations. The production startup guard must remain fail-closed until the standalone implementation passes the same core capability and security conformance requirements as the other storage modes.

Approved first-party standalone uses the separately operated DII State Authority as its explicitly selected durable state plane. This is an internal implementation dependency of that profile, not a customer-selected storage mode and not a DII-owned database. It must be configured explicitly and fail closed when unavailable. Do not add customer PostgreSQL, MIS, hidden KV/R2/DO sidecars, process-local persistence or a portable-credential fallback. Delegated installations and customer-selected persistence modes must not acquire this State Authority dependency.

The standalone implementation must demonstrate durable DII identity lifecycle, proofing references, organisation relationships, authorization policy, privacy export/deletion, audit/history, tenant isolation and abuse controls. Its MAS integration must demonstrate authenticated-principal binding, credential/MFA/recovery ownership, session validation and revocation propagation, replay protection and token/JWKS trust without duplicating MAS-owned authentication state. Any capability that is not genuinely implemented and qualified must remain unavailable in the runtime capability document; no volatile substitute may be described as durable or globally consistent.

A customer selecting standalone must not be asked to configure a customer database or MIS. The standalone installation package must provide all required DII components, preflight checks, capability reporting, upgrade/backup/recovery guidance applicable to this mode, and conformance tests. The State Authority state-plane decision is fixed by the owner-approved ADR. The remaining engineering gate is implementation and real runtime qualification; do not enable production selection until those checks pass.

## 2. DII with a customer-owned PostgreSQL database

The DII installation package supplies the PostgreSQL driver, metadata adapter, account-security rate-limiter adapter, SQL schema bundles, preflight validation and conformance tooling. Customers connect a database they own and control; they do not need to implement a metadata HTTP API or a separate rate-limiter service.

The current bundled adapter selection is:

- `IDENTITY_CUSTOMER_METADATA_STORE_MODULE=builtin:postgres`
- `IDENTITY_CUSTOMER_METADATA_DATABASE_URL=<customer-owned PostgreSQL URL>`
- `IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE=builtin:postgres`
- `IDENTITY_RATE_LIMIT_POSTGRES_URL=<same or separately approved customer PostgreSQL URL>`
- `IDENTITY_RATE_LIMIT_TENANT_ID=<same tenant as DII>`
- `IDENTITY_RATE_LIMIT_HMAC_KEY=<32-byte base64url key>`

The customer applies the versioned schema from the installation package using its own database change-control process. DII does not run customer migrations automatically. Use a least-privilege database role, TLS certificate verification, tenant isolation, backup/restore, and tested upgrade/rollback procedures. The PostgreSQL metadata schema is in `apps/identity-core/sql/customer-metadata-store.sql`; rate-limit schema is in `apps/identity-core/sql/customer-postgres-rate-limiter.sql`.

The customer may choose the same PostgreSQL cluster for metadata and rate-limit state, using separate least-privilege roles and schemas/permissions as documented. The URLs are separate configuration fields so the customer can isolate them if desired.

## 3. DII with Metadusk MIS

See [DII ↔ MIS persistence integration contract](../integration/DII-MIS-PERSISTENCE-INTEGRATION-CONTRACT.md) for the target provider semantics and qualification gates.

**Launch requirement:** MIS is an optional customer choice but must be implemented, supported and qualified as a selectable mode in the DII launch release. It is not a mandatory dependency for standalone DII or customer-owned storage.

**Current status:** MIS is not yet available for production installation. The current adapter/provider work remains incomplete; keep this option visible as an unavailable launch-in-progress mode until all qualification gates below pass. Do not describe it as a post-launch feature or imply it is already production-ready.

Before enabling it, Metadusk must publish and qualify a versioned DII-to-MIS persistence contract covering tenant isolation, atomic single-use operations, session and token revocation, concurrency, expiry, deletion, backup/restore and failure semantics. MIS must pass the same adapter conformance suites as the customer database implementation. No MIS runtime dependency, secret, endpoint or deployment resource is required by DII today.


## 4. Delegated Customer Identity — delegated customer tenancy and administration

This option remains supported alongside Customer-Hosted DII. DII remains the identity provider; delegated means the customer receives delegated control over its tenant, organization, application and identity-administration scope through DII's supported controls. It does not mean the customer must supply another identity provider. Customer applications and directories may integrate with DII through supported APIs, SDKs and adapters, but those integrations are optional unless a specific deployment contract explicitly requires one.

DII must enforce tenant and authority binding for every operation, keep privileged platform administration separate from customer-delegated administration, and fail closed on invalid scopes or untrusted tenant context. Authentication, credential and session responsibilities continue to follow the approved DII/MAS product boundary. This option is distinct from the hosting location: it can be used with Metadusk-hosted or customer-hosted DII when the chosen combination is qualified.

## Internal first-party persistence component: DII State Authority

The DII State Authority is the explicitly selected durable state plane for first-party standalone only. It is not a customer-facing installation mode, a fourth storage choice, or a universal dependency. It provides tenant-scoped DII identity lifecycle, proofing references, idempotency, status/revocation versions, privacy workflow state and privacy-minimised audit receipts under its versioned contract. MAS authentication material remains outside it.

The existing signer/audit-witness synthetic qualification proves only that isolated signing-and-witness path; it does not qualify the complete DII identity runtime, tenant isolation, cross-instance consistency, privacy workflows, backup/restore or production traffic. Those internal technical gates remain fail-closed until real runtime conformance is demonstrated. Production infrastructure and traffic changes remain separately approval-gated.

A deployment selecting this arrangement must declare it explicitly and fail closed when its authority is unavailable. Do not use it to satisfy the no-DII-storage standalone requirement, and do not add it as a dependency to customer-owned database or MIS deployments. The existing isolated service must remain isolated from public ingress and production traffic until separately approved release gates and cutover authorization are satisfied.

## Selection and support boundary

- The four existing customer-facing installation modes remain Standalone, Customer Database, Metadusk MIS and Delegated Customer Identity. Hosting location (Metadusk-hosted or customer-hosted) is a separate deployment dimension and does not replace any mode.
- A customer may change modes only through a reviewed migration/cutover plan; do not switch persistence providers by changing one environment variable against live data.
- Standalone is intended to be full-capability and database-free; first-party standalone uses the explicitly selected DII State Authority for durable state. The current memory-backed implementation is not launch-qualified.
- Customer Database and Metadusk MIS are customer persistence choices. Delegated Customer Identity is a DII-native identity mode with delegated tenant/organization/application administration; it does not require a customer identity provider.
- DII State Authority is internal to first-party standalone and is not a customer-selectable mode or fallback for other installations.
- DII-bundled database adapters are optional. No database is provisioned or owned by Metadusk on behalf of a customer.
- External OIDC, metadata HTTP and distributed rate-limiter integrations remain optional adapter choices; they are not prerequisites when the customer selects the bundled PostgreSQL adapters.

## Commercial plans and pricing

Technical storage/state selection and commercial entitlement are separate decisions. Commercial definitions, billing dimensions, installer behavior and approval gates are documented in [DII plans, pricing and commercial entitlements](../commercial/DII-PLANS-AND-PRICING.md). Do not infer that the State Authority arrangement has a separately approved commercial plan or checkout entitlement unless the catalogue and commercial approval explicitly say so.

The machine-readable catalogue is `apps/identity-core/config/commercial-plans.json`. Prices and quantitative usage allowances are intentionally unset pending commercial approval. The catalogue does not connect a payment provider or authorize checkout.

For a released standalone selection, generate a non-secret, release-gated environment draft from `apps/identity-core`:

```sh
npm run configure:plan -- --plan dii_standalone --issuer https://identity.example.com --audiences https://api.example.com --output /absolute/path/identity.env
```

The generator creates the file with owner-only permissions, refuses to overwrite an existing file, and keeps `IDENTITY_PRODUCTION_RELEASE_APPROVED=false`. It does not accept or store credentials, authorize production, or enable billing. Customer Database and MIS configuration generation remains blocked until their respective release gates are approved. Their qualification is part of launch readiness, not deferred post-launch scope.

- **DII Standalone:** full-capability, no-customer-database/no-MIS plan; production selection remains blocked until standalone parity is implemented and qualified.
- **DII Customer Database:** professional plan; customer pays for DII licensing and approved usage, not database infrastructure they operate.
- **DII with Metadusk MIS:** optional premium plan and required launch option; it is currently unavailable for production selection until MIS and its DII adapter are released and qualified. Do not label it post-launch.
- **DII State Authority:** explicit technical arrangement with separate operational and qualification gates; commercial entitlement must be confirmed independently.

The installation mode and commercial entitlement are separate checks. A subscription must never enable unsupported runtime features, and a runtime configuration must never silently upgrade a customer's plan. Mode changes require explicit consent and a reviewed data cutover.
