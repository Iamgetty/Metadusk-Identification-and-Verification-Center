# DII runtime capability discovery

**Contract version:** 1.0.0

DII exposes `GET /.well-known/dii-capabilities` as a public, non-sensitive discovery document. It reports the explicitly selected storage mode, identity-authority model and runtime wiring for capability families. It does not expose tenant identifiers, customer endpoints, credentials, key material or provider exception details.

Set `IDENTITY_STORAGE_MODE` to one of:

- `standalone` — no customer database and no MIS connected;
- `customer-owned` — customer-controlled database/storage integration;
- `metadusk-mis` — separate MIS facility, only after release and qualification;
- unset — reported as `unselected`; DII never infers storage mode from identity authority or runtime profile.

Each capability is reported as `configured` or `not-configured` based on runtime service wiring. This is an availability/configuration signal only. It does not prove correctness, durability, tenant isolation, replay resistance, recovery quality or security assurance. Overall qualification therefore remains `not-qualified` until exact-head conformance and production qualification evidence exists for the selected mode and authority profile. MIS remains not production-ready until its independent release gate passes.

Proofing, audit/history, privacy export and key rotation remain `not-configured` until their runtime services are explicitly wired. Do not mark them configured by environment flag or documentation assertion alone.

The endpoint reports `diiOwnsDatabase: false) in every mode. The three storage choices are independent of delegated versus first-party identity authority.
