# DII runtime capability discovery

**Contract version:** 1.3.0

DII exposes `GET /.well-known/dii-capabilities` as a public, non-sensitive discovery document. It reports the storage mode resolved from initialized runtime authorities, the independently selected identity-authority model, runtime profile and capability wiring. It does not expose tenant identifiers, customer endpoints, credentials, key material or provider exception details.

## Storage-mode resolution

Storage mode is derived from the authorities actually initialized by the runtime. It is not selected by a display-only environment label, inferred from identity authority, or inferred from the runtime profile.

The runtime reports one of:

- `standalone` — the explicitly selected standalone profile, with no connected customer database or MIS;
- `customer-owned` — a configured customer-owned database adapter, or both customer identity and customer metadata authorities;
- `metadusk-mis` — an initialized MIS provider;
- `unselected` — no complete supported storage arrangement has been initialized.

An initialized MIS provider takes precedence, followed by the standalone profile, then a complete customer-owned arrangement. A partial customer-provider configuration remains `unselected`; DII must not imply a complete storage mode from one provider alone.

The reported `stateCustody` values describe runtime wiring, not a durability guarantee:

- `process-memory-non-durable` for standalone;
- `customer-controlled` for customer-owned;
- `metadusk-mis` for MIS;
- `unresolved` when no storage arrangement is selected.

DII reports `diiOwnsDatabase: false` in every mode. Storage choice is independent of identity authority: `first-party` means DII is the identity authority, while `delegated` means the customer retains identity authority. Neither value selects a storage mode.

## Capability and qualification semantics

The version 1.3.0 document reports 18 capability families plus a separate optional State Authority status. Each capability has:

- `availability`: `configured` only when the corresponding runtime service is explicitly wired; otherwise `not-configured`;
- `assurance`: `unverified` until the selected mode and authority profile pass the required conformance and assurance work.

A `configured` value is only a runtime-wiring signal. It does not prove correctness, durability, tenant isolation, replay resistance, recovery quality or security assurance. Do not mark capabilities configured by environment flag or documentation assertion alone.

## Optional State Authority

`stateAuthority` is a separate technical capability, not a fourth customer storage mode and not a database-ownership claim. It reports `not-configured` by default. It becomes `configured` only when the DII MAS registration runtime has initialized its State Authority-backed provider; its `scope` is then `mas-registration`. `assurance` remains `unverified` in every case. This status does not prove the remote Worker, signer, audit witness, recovery path or production integration is healthy or qualified. It does not change `storage.mode`, `storage.stateCustody`, `diiOwnsDatabase` or overall qualification. Other State Authority consumers are not inferred from this MAS-specific wiring signal.

Overall qualification remains `not-qualified` until exact-release conformance and production qualification evidence exists for the selected storage mode and authority profile. MIS is additionally reported as `not-production-ready` until its independent release gate passes. The discovery document is not a production-readiness assertion.

Proofing, audit/history, privacy export and key rotation remain `not-configured` until their corresponding runtime services are explicitly wired. Missing state authorities must fail closed for operations that depend on them; they must not fall back to process-local state or an unapproved persistence system.
