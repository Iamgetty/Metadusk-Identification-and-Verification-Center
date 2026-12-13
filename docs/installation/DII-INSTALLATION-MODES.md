# DII customer installation modes

DII is one product with three selectable deployment modes. Customers select a mode during installation; they do not build separate DII support services.

## 1. Standalone DII — no database

**Current qualification status:** the core supports its in-memory repositories, but the dedicated production installation/release profile for standalone mode is not yet complete. Treat this mode as development, sandbox or explicitly non-durable use until its production startup guard, rate controls and security conformance are implemented and tested. Do not mistake the existing delegated-production profile for this mode; that profile still requires its configured OIDC and durable state providers.

- No customer database connection is configured.
- DII uses its built-in in-memory identity/session and registry implementations.
- This is a single-instance, non-durable mode: process restart or replacement loses local identities, sessions, OAuth state, application registrations and other in-memory records.
- Do not use this mode where durable account lifecycle, cross-instance sessions, revocation guarantees, recovery or audit retention are required.
- The target production runtime must fail closed or return an explicit unavailable/not-configured response for features whose security contract requires durable shared state. It must not silently claim that process memory is durable.
- Signing remains through the approved managed signing provider in production. Edge protections must be configured at the deployment boundary.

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

MIS is under development. This mode is planned, not available for production installation.

Before enabling it, Metadusk must publish and qualify a versioned DII-to-MIS persistence contract covering tenant isolation, atomic single-use operations, session and token revocation, concurrency, expiry, deletion, backup/restore and failure semantics. MIS must pass the same adapter conformance suites as the customer database implementation. No MIS runtime dependency, secret, endpoint or deployment resource is required by DII today.

## Selection and support boundary

- The three modes are mutually exclusive per DII deployment.
- A customer may change modes only through a reviewed migration/cutover plan; do not switch persistence providers by changing one environment variable against live data.
- The standalone mode is intentionally non-durable. A customer needing durable state should choose its own database or wait for MIS.
- DII-bundled database adapters are optional. No database is provisioned or owned by Metadusk on behalf of a customer.
- External OIDC, metadata HTTP and distributed rate-limiter integrations remain optional adapter choices; they are not prerequisites when the customer selects the bundled PostgreSQL adapters.
