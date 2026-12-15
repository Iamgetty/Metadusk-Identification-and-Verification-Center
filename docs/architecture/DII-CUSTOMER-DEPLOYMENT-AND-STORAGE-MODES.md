# DII customer deployment and storage modes

**Owner-approved architecture decision — 2026-12-14**

DII is a complete identity infrastructure product and is deliberately **zero-database itself**. DII does not own, operate, bundle, or require its own database as a product dependency. Database and storage are customer-selected integrations, not a database belonging to DII.

## The three customer choices

### 1. DII standalone — no database

A customer may use DII without connecting any database: no customer-owned DB and no MIS. DII remains a fully usable identity infrastructure product in this mode. This is a first-class supported customer choice, not a trial, temporary fallback, or incomplete setup.

DII must not quietly introduce an internal database or make this mode depend on one.

### 2. DII + customer-owned database

A customer may connect a database that the customer owns and controls. DII integrates with that database through supported adapters and versioned contracts. The customer retains responsibility for the database, its credentials, access policies, schema/migrations, backups, retention and availability, subject to the agreed integration contract.

### 3. DII + Metadusk storage facility (MIS)

A customer may choose DII together with Metadusk's MIS storage facility. This is the Metadusk-managed storage option. **MIS integration is under development and is not currently an available production customer option.** Do not present it as implemented, qualified, or required for DII operation.

## Zero-database DII boundary

- DII itself remains database-free in all three modes.
- DII does not provision or operate a default DII-owned database for customer identity data.
- In Choice 1, no customer database or MIS is connected.
- In Choice 2, the connected database belongs to the customer.
- In Choice 3, storage is provided by MIS, a separate Metadusk facility integrated with DII; MIS is not a database owned by DII.
- Database adapters and storage integrations must not turn DII into the owner/operator of the connected storage facility.
- Product documentation and deployment configuration must state clearly which customer-selected mode is active.

## DII identity-provider and IAM capabilities

DII is an identity-provider and IAM platform in its own right. Its first-party mode provides DII-native identity authority, registration and lifecycle, authentication, MFA/recovery, sessions/revocation, authorization, OAuth 2.0 and OpenID Connect provider capabilities, token issuance/validation, JWKS, application/client management, SSO and federation.

Google, Microsoft Entra ID, Okta, Auth0 and other external identity systems are optional federation connectors. They are not required to run DII, are not a prerequisite for first-party identity, and are configured only when a customer explicitly wants an external identity source or federation relationship.

In delegated mode, the customer retains authority over its identities. That authority can be the customer's own application/database integration or an identity system the customer already operates. The customer is not forced to adopt a third-party IdP. DII must preserve the delegated boundary and must not create shadow accounts or assume ownership of customer credentials.

The currently incomplete standalone runtime's disabled OAuth/OIDC issuance is an implementation gap against the approved product capability contract, not a product limitation or an acceptable final launch state. The runtime must be completed and conformance-tested before that mode is represented as production-ready.

## Identification capability parity

All three customer choices must provide the same identification and verification capabilities and assurance quality. Storage selection may change state custody, persistence, retention, backup and recovery responsibilities; it must not reduce registration/proofing, authentication, MFA/recovery, identity lifecycle, sessions/revocation, applicable OAuth/OIDC, audit/history, tenant isolation, abuse controls or signing capabilities.

Choice 1's complete no-database design and the shared conformance suite are specified in [DII storage-mode parity and state contract](DII-STORAGE-MODE-PARITY-AND-STATE-CONTRACT.md). The current database-free runtime tests and first-party ephemeral preview do not yet prove full parity. Do not call any mode production-qualified until the same synthetic conformance suite passes against it.

## Customer selection is independent

These are customer-selectable deployment/storage choices. They are not DII identity-authority pillars, and they must not be conflated with delegated identity or first-party identity. DII provides identity infrastructure; customers decide whether to connect no database, their own database, or (when available) Metadusk MIS.

## TradeMate — first customer integration

TradeMate has selected **Choice 2: DII + TradeMate-owned PostgreSQL database**.

- DII integrates with TradeMate's existing PostgreSQL through the supported customer DB adapter and versioned schema contract.
- TradeMate retains ownership and control of its database and its customer identity/account lifecycle.
- DII must not create shadow Metadusk accounts or take over TradeMate's password, MFA, recovery or deletion authority.
- TradeMate does not use Choice 1 for this integration.
- TradeMate does not use Choice 3; MIS is still under development and is not available for this production integration.

## Non-negotiable implementation rules

- DII must remain zero-database itself.
- DII must not require MIS in order to run.
- DII must not require every customer to bring a database.
- No-database mode must not use process-local memory or an unapproved hidden store as a substitute for durable state.
- All three choices must pass the same identification capability and assurance conformance suite.
- Customer-owned database integration is optional, not universal.
- MIS is an optional future storage choice, not a current launch dependency for Choices 1 or 2.
- Do not silently change a customer's selected mode or switch storage providers.
- Document each customer's selected mode in its deployment configuration and customer runbook.
- Keep identity authority, customer deployment mode and storage ownership as distinct concepts.

This decision supersedes any earlier repository wording that describes the three choices as DII architecture pillars, makes a customer database universally mandatory, makes MIS a prerequisite for DII, or assumes DII itself owns or requires a database.
