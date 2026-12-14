# DII identity authority, storage and launch contract

**Owner-approved decision — 2026-12-14 (supersedes conflicting earlier persistence requirements)**

DII is one identity infrastructure product. Identity authority, customer storage selection and service deployment are separate dimensions. DII itself is **zero-database**: it does not own, bundle, provision or require a DII-owned database.

## 1. Identity authority is independent of storage

DII supports two identity-authority models:

- **Delegated identity:** the customer or its chosen identity provider remains authoritative for customer accounts and lifecycle. DII supplies protocol, federation, validation and configured security services.
- **First-party identity:** DII acts as identity authority for Metadusk identities and owns the Metadusk account lifecycle.

These authority models are not the three customer storage choices. Either authority model must use only the explicitly selected state authority and storage integrations. TradeMate is delegated identity and retains its own identity lifecycle.

## 2. The three customer storage choices

1. **DII standalone — no database connected.** No customer database and no MIS are connected. This is a first-class product choice, not a trial or reduced identification tier.
2. **DII + customer-owned database.** The customer connects and controls its own database. DII supplies versioned adapters/contracts and read-only compatibility verification. The customer owns schema application, credentials, access policy, backup, retention and availability.
3. **DII + Metadusk MIS.** The customer selects the separate Metadusk Information Storage facility. MIS is under development and is not currently a production option or a launch dependency for Choices 1 or 2.

DII does not own the database in Choices 2 or 3. In Choice 1 there is no connected database or hidden DII-owned substitute.

## 3. Identification capability parity — mandatory acceptance invariant

Storage choice must not reduce the identity or identification capability, verification quality, security policy or supported identity protocols available to a customer. The same functional acceptance suite must pass in all three modes for:

- identity registration and identity proofing/verification flows;
- authentication and identity assertion validation;
- MFA enrollment, challenge and recovery flows;
- identity/profile lifecycle and status handling;
- session creation, validation, expiry and revocation;
- consent and OAuth/OIDC protocol state where those protocols are enabled;
- audit/history evidence and privacy-governed export/deletion;
- tenant isolation, abuse controls, signing and key rotation.

The provider or storage mode may change where state is held and who is responsible for durability; it must not silently change verification methods, assurance levels, policy outcomes or API semantics. Capability discovery must report the selected mode and state guarantees explicitly. A mode is not production-qualified until the same synthetic conformance suite passes against it.

## 4. No-database state contract

Choice 1 cannot use process-local memory as a substitute for durable identity, session, MFA, recovery, consent, revocation or audit state. It must not claim durable account history when no durable authority exists.

A no-database installation must complete the full supported identification workflow using a qualified no-database design: customer-delegated authority outside DII where applicable, and/or portable user-held cryptographic credentials and authenticators with DII's managed signing/verification services. The design must specify how registration, authentication, MFA/recovery, credential status/revocation, session expiry, account lifecycle and audit evidence work without a connected database. Client-held credentials are not a DII database; however, their custody and recovery responsibilities must be explicit.

No implementation may claim parity by silently adding an unapproved KV store, object store, cache, database, process-local map or external persistence vendor. If a required state transition cannot be made safely under the selected no-database design, the implementation must fail closed and the mode remains unqualified until the design is completed. Short-lived credentials, signed status assertions or customer-controlled authority may be used only with documented threat analysis and conformance tests proving the required security semantics.

## 5. Customer-owned database contract

- DII uses only the customer-selected adapter and versioned schema contract.
- Customer migrations are customer-applied. DII may verify schema versions/checksums read-only; it must never auto-apply customer migrations.
- Runtime access is least privilege, tenant-scoped and TLS-verified.
- Customer-owned backups, retention, restore and availability remain the customer's responsibility.
- DII must not create shadow Metadusk accounts or take over customer password, MFA, recovery or deletion authority in delegated mode.

## 6. TradeMate — explicit Choice 2

TradeMate has selected **DII + TradeMate-owned PostgreSQL**:

- DII integrates through the TradeMate customer PostgreSQL adapter and versioned schema contract.
- TradeMate retains database ownership/control and customer identity/account lifecycle.
- TradeMate does not use Choice 1 for this integration.
- TradeMate does not use Choice 3; MIS is not yet production-ready.
- TradeMate's database is not a DII-owned database and is not a universal DII dependency.

## 7. MIS contract

MIS is a separate Metadusk storage facility, not a database owned by DII. Its adapter, security boundary, data ownership, retention, backup/restore, tenant isolation and production conformance must be completed before Choice 3 is offered. MIS is not required for Choice 1 or Choice 2.

## 8. Release and qualification gates

A storage mode is production-ready only when all of the following are evidenced for that mode:

1. The same identity/identification parity suite passes, including cross-instance and concurrency tests where applicable.
2. No hidden or unapproved persistence is used; state ownership and durability guarantees are explicit.
3. Registration, authentication, MFA/recovery, session lifecycle, revocation and audit/history semantics are tested end-to-end.
4. Tenant isolation, privacy, deletion, abuse controls, signing and key rotation pass security tests.
5. Backup/restore and disaster-recovery responsibilities are tested for modes that promise durable provider-side state; portable-credential recovery is tested for the no-database mode.
6. Customer/provider conformance, operational readiness and independent security/privacy gates are accepted.

A successful unit test or a memory-backed preview is not proof of production parity.

## 9. Current implementation and deployment status

The repository currently contains database-free delegated runtime tests and a first-party ephemeral preview, but those tests do not establish full production parity. The current first-party PostgreSQL implementation is not evidence that DII may require a DII-owned database; it must be adapted to the selected customer storage mode or replaced by a qualified zero-database design.

As of the latest verified deployment snapshot (2026-12-14):

- PR #229 is merged; the delegated and first-party code paths exist, but the storage-mode parity invariant has not yet been qualified.
- TradeMate's restricted-role PostgreSQL TLS login, schema/checksum/RLS and synthetic account-security qualification remain outstanding.
- The dedicated DII ECR repository contained zero production images; the DII application container was not deployed.
- The dedicated DII tunnel was inactive and the DII Worker still targeted the old shared tunnel. No cutover is authorized by this contract.
- MIS adapter and production-equivalent conformance remain outstanding.
- The exact-main CI run 49346844897 was in progress at the last recorded check; do not claim it passed without a fresh result for the current head.

## 10. Change control and infrastructure boundaries

This contract does not authorize production AWS/Cloudflare changes, image publication, tunnel activation, route changes, provider activation, customer database connections or live identity processing. Each gated production action requires the applicable explicit approval.

Keep the MTS VPC, MTS Worker/binding, MTS routing and MTS service untouched. Do not retire the old shared VPC while TradeMate RDS peering or MTS still depends on it. Preserve existing shared Cloudflare Worker hostnames and bindings until the DII-only origin is healthy and an approved cutover is executed.

This contract supersedes earlier wording that makes first-party PostgreSQL universally mandatory, describes database-free operation as limited to non-durable/basic capabilities, or treats MIS as a prerequisite for DII identity functionality.
