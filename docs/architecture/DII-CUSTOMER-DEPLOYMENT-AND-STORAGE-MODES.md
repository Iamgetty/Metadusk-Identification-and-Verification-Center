# DII customer deployment and storage modes

**Owner-approved architecture decision — 2026-12-14**

DII is a complete identity infrastructure product. It does not require every customer to connect a database, and it does not require Metadusk MIS to operate. Customers choose the deployment/storage arrangement that fits their needs.

## The three customer choices

### 1. DII standalone — no customer database

A customer may use DII without connecting or supplying a database. DII remains a fully usable identity infrastructure product in this mode. Do not describe this option as a limited trial, a temporary fallback, or a mode that requires the customer to provide another database.

The product must accurately implement and document the capabilities available in this mode. Do not silently claim that data is durable when it is not; persistence behaviour and any operational limits must be explicit and truthful.

### 2. DII + customer-owned database

A customer may connect a database that the customer owns and controls. DII integrates with that database through supported adapters and versioned contracts. The customer retains responsibility for the database, its credentials, access policies, schema/migrations, backups, retention and availability, subject to the agreed integration contract.

### 3. DII + Metadusk storage facility (MIS)

A customer may choose DII together with Metadusk's MIS storage facility. This is the Metadusk-managed storage option. **MIS integration is under development and is not currently an available production customer option.** Do not present it as implemented, qualified, or required for DII operation.

## Customer selection is independent

These are customer-selectable deployment/storage choices. They are not DII identity-authority pillars, and they must not be conflated with delegated identity or first-party identity. DII must support its identity capabilities according to the selected mode and its documented contract.

## TradeMate — first customer integration

TradeMate may be integrated as DII's first customer using either:

- **Choice 1:** DII standalone, with no TradeMate database connected; or
- **Choice 2:** DII integrated with TradeMate's own database.

**Choice 3 (MIS) is not available for TradeMate now**, because MIS is still under development. Do not select or implement a TradeMate mode by assumption: the integration plan must explicitly record whether TradeMate is using Choice 1 or Choice 2 before configuring or qualifying that customer deployment.

If Choice 2 is selected, TradeMate retains ownership of its database and its customer identity/account lifecycle. DII must not create shadow Metadusk accounts or take over TradeMate's password, MFA, recovery or deletion authority. If Choice 1 is selected, do not introduce a TradeMate database dependency.

## Non-negotiable implementation rules

- DII must not require MIS in order to run.
- DII must not require every customer to bring a database.
- Customer-owned database integration is optional, not universal.
- MIS is an optional future storage choice, not a current launch dependency for Choices 1 or 2.
- Do not silently change a customer's selected mode or switch storage providers.
- Document each customer's selected mode in its deployment configuration and customer runbook.
- Keep identity authority, customer deployment mode and storage ownership as distinct concepts.

This decision supersedes any earlier repository wording that describes the three choices as DII architecture pillars, makes a customer database universally mandatory, makes MIS a prerequisite for DII, or assumes TradeMate must use Choice 2.
