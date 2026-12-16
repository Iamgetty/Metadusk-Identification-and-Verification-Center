# DII customer installation modes

DII is one product with three selectable deployment modes. Customers select a mode during installation; they do not build separate DII support services.

## DII's native IAM and identity-provider role

DII is the IAM and identity-provider product; an external IdP is not needed for DII to authenticate users or provide identity services. In its first-party authority mode, DII itself manages identities and lifecycle, authentication, MFA/recovery, sessions/revocation, authorization, OAuth 2.0 / OpenID Connect provider endpoints, token issuance/validation, JWKS, application/client registration, SSO and federation.

External systems such as Google, Microsoft Entra ID, Okta and Auth0 are optional federation connectors for customers who explicitly want social login, enterprise SSO or an external identity source. They are not required setup dependencies.

In delegated mode, the customer's existing identity authority remains authoritative. It may be the customer's own application/database adapter or an identity system the customer already operates. Do not assume or require an external SaaS IdP.

The current standalone runtime's disabled OAuth/OIDC issuance and JWKS are implementation gaps, not intended product limitations. They must be resolved and tested before standalone is called launch-ready or production-qualified.

## 1. Standalone DII — no database

**Implementation status:** an explicit `standalone` production profile has a release-gated startup preflight, bounded built-in process-local rate limiter, single-instance acknowledgement and non-durability acknowledgement. Its environment template and installation guide are in `apps/identity-core/deploy/`. The full Identity Core tests and required CI checks passed at code commit `20cc9a5c953f94e74529ab022aaa9a72a78556d9`; release approval and security review remain separate.

- No customer database connection is configured.
- DII uses its built-in in-memory identity/session and registry implementations.
- This is a single-instance, non-durable mode: process restart or replacement loses local identities, sessions, OAuth state, application registrations and other in-memory records.
- Do not use this mode where durable account lifecycle, cross-instance sessions, revocation guarantees, recovery or audit retention are required.
- The runtime must never represent this process-local state as durable. Features that require configured external delivery or durable authority must remain unavailable; the built-in local repositories are explicitly volatile.
- OAuth/OIDC token issuance, JWKS publication and federation are disabled because protocol state and revocation cannot be made durable without a selected persistence provider. No signing service is required in this mode. Edge protections must be configured at the deployment boundary.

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

## Selection and support boundary

- The three modes are mutually exclusive per DII deployment.
- A customer may change modes only through a reviewed migration/cutover plan; do not switch persistence providers by changing one environment variable against live data.
- Standalone is intended to be a full-capability, zero-DII-storage mode; the current memory-backed implementation is not launch-qualified. Do not market its present preview limitations as the product contract.
- Customer-owned storage and MIS are optional alternatives, and both must be supported and qualified in the launch release. A customer may choose standalone without either one.
- DII-bundled database adapters are optional. No database is provisioned or owned by Metadusk on behalf of a customer.
- External OIDC, metadata HTTP and distributed rate-limiter integrations remain optional adapter choices; they are not prerequisites when the customer selects the bundled PostgreSQL adapters.

## Commercial plans and pricing

Each installation mode maps to a separate commercial plan. The commercial definition, billing dimensions, installer behavior and approval gates are documented in [DII plans, pricing and commercial entitlements](../commercial/DII-PLANS-AND-PRICING.md).

The machine-readable catalogue is `apps/identity-core/config/commercial-plans.json`. Prices and quantitative usage allowances are intentionally unset pending commercial approval. The catalogue does not connect a payment provider or authorize checkout.

For a released standalone selection, generate a non-secret, release-gated environment draft from `apps/identity-core`:

```sh
npm run configure:plan -- --plan dii_standalone --issuer https://identity.example.com --audiences https://api.example.com --output /absolute/path/identity.env
```

The generator creates the file with owner-only permissions, refuses to overwrite an existing file, and keeps `IDENTITY_PRODUCTION_RELEASE_APPROVED=false`. It does not accept or store credentials, authorize production, or enable billing. Customer Database and MIS configuration generation remains blocked until their respective release gates are approved. Their qualification is part of launch readiness, not deferred post-launch scope.

- **DII Standalone:** entry plan; volatile state and disabled protocol capabilities must be disclosed.
- **DII Customer Database:** professional plan; customer pays for DII licensing and approved usage, not database infrastructure they operate.
- **DII with Metadusk MIS:** optional premium plan and required launch option; it is currently unavailable for production selection until MIS and its DII adapter are released and qualified. Do not label it post-launch.

The installation mode and commercial entitlement are separate checks. A subscription must never enable unsupported runtime features, and a runtime configuration must never silently upgrade a customer's plan. Mode changes require explicit consent and a reviewed data cutover.
