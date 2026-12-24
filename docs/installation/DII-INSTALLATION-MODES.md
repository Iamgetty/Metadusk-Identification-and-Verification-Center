# DII customer installation modes

DII is one product with four explicit technical storage/state arrangements. Customers select exactly one arrangement during installation; they do not build separate DII support services. The selected arrangement is independent of the first-party or delegated identity-authority profile.

## DII's native IAM and identity-provider role

DII is the IAM and identity-provider product; an external IdP is not needed for DII to authenticate users or provide identity services. In its first-party authority mode, DII itself manages identities and lifecycle, authentication, MFA/recovery, sessions/revocation, authorization, OAuth 2.0 / OpenID Connect provider endpoints, token issuance/validation, JWKS, application/client registration, SSO and federation.

External systems such as Google, Microsoft Entra ID, Okta and Auth0 are optional federation connectors for customers who explicitly want social login, enterprise SSO or an external identity source. They are not required setup dependencies.

In delegated mode, the customer's existing identity authority remains authoritative. It may be the customer's own application/database adapter or an identity system the customer already operates. Do not assume or require an external SaaS IdP.

The current standalone runtime's disabled OAuth/OIDC issuance and JWKS are implementation gaps, not intended product limitations. They must be resolved and tested before standalone is called launch-ready or production-qualified.

## 1. Standalone DII — no customer database and no MIS

**Product contract:** standalone is a first-class, full-capability DII deployment choice. It requires neither a customer-owned database nor MIS. It is not a reduced-capability, trial, volatile-only or single-instance product tier. The customer selects this mode instead of the other three storage/state arrangements.

**Implementation status:** not yet production-qualified. The existing in-memory runtime is a development/preview implementation only. Its process-local identities, sessions, registries and protocol state are volatile; OAuth/OIDC issuance and JWKS are currently disabled in that runtime. Those are implementation gaps, not approved standalone product limitations. The production startup guard must remain fail-closed until the standalone implementation passes the same core capability and security conformance requirements as the other storage modes.

Standalone must not acquire a hidden or implicit dependency on a DII-operated database, Durable Object/SQLite, KV, object storage, cache, signer-side registry, customer database, MIS, or DII State Authority. DII State Authority is a separate, explicit fourth arrangement; it is never an implicit standalone dependency. The portable-credential/external-state-authority proposal is not a substitute for the approved standalone storage boundary.

The standalone implementation must demonstrate safe semantics for identity lifecycle, holder/authenticator binding, MFA and recovery, replay prevention, sessions and revocation, OAuth/OIDC state and token lifecycle, privacy export/deletion, audit/history, tenant isolation and abuse controls while respecting this storage boundary. Any capability that is not genuinely implemented and qualified must remain unavailable in the runtime capability document; no volatile substitute may be described as durable or globally consistent.

A customer selecting standalone must not be asked to configure a customer database or MIS. The standalone installation package must provide all required DII components, preflight checks, capability reporting, upgrade/backup/recovery guidance applicable to this mode, and conformance tests. The exact standalone state and protocol design remains an open engineering gate; do not enable production selection until that design is implemented and independently qualified.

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


## 4. DII State Authority — explicit Metadusk-operated state arrangement

This is a separate, opt-in arrangement for deployments that explicitly select DII State Authority. It is not part of standalone, customer-owned PostgreSQL or MIS, and it must never be silently selected as a fallback. DII State Authority provides the durable, consistency-controlled state assigned by its versioned service contract, including tenant-scoped identity lifecycle, credential and session revocation, atomic single-use protocol state, and durable audit checkpoints where those capabilities are enabled.

The State Authority service and its isolated signer/audit-witness path have passed a synthetic qualification covering signer readiness, witness readiness, receipt append and receipt verification. That qualification proves the isolated signing-and-witness path only; it does not by itself qualify all DII identity capabilities, any of the eight storage/authority runtime profiles, production customer traffic, or a production cutover. The full State Authority profile must still pass real runtime conformance for tenant isolation, cross-instance consistency, atomicity, revocation propagation, audit integrity, privacy export/deletion, failure handling, backup and restore.

A deployment selecting this arrangement must declare it explicitly and fail closed when its authority is unavailable. Do not use it to satisfy the no-DII-storage standalone requirement, and do not add it as a dependency to customer-owned database or MIS deployments. The existing isolated service must remain isolated from public ingress and production traffic until separately approved release gates and cutover authorization are satisfied.

## Selection and support boundary

- The four technical storage/state arrangements are mutually exclusive per DII deployment.
- A customer may change modes only through a reviewed migration/cutover plan; do not switch persistence providers by changing one environment variable against live data.
- Standalone is intended to be a full-capability, zero-DII-storage mode; the current memory-backed implementation is not launch-qualified. Do not market its present preview limitations as the product contract.
- Customer-owned storage, MIS and DII State Authority are explicit alternatives, and each requires its own real-provider qualification. A customer may choose standalone without any of them.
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
