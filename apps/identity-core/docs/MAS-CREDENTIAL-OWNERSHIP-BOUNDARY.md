# DII–MAS credential ownership boundary

**Status:** contract foundation only; not runtime-integrated or production-qualified.

## Ownership

- **MAS** is the sole authority for passwords, password verifiers, passkeys, MFA credentials, credential recovery, login authentication, sessions, refresh/authentication tokens, session revocation and credential lifecycle.
- **DII** owns identity records, identity status/authority, identity profile attributes, identity-to-tenant relationships and DII-issued identity/proofing assertions.
- DII must not accept password material in identity registration messages, hash or persist password verifiers, verify passwords, reset passwords, or independently mint login sessions.

## Adapter contract

`apps/identity-core/src/mas-credential-authority-contract.mjs` defines the required MAS adapter operations and a fail-closed shape validator. Production guarantees are declarations only and require independent live evidence; this validator does not prove them.

Required operations cover identity registration coordination, credential authentication, session creation/validation/revocation, reauthentication, password recovery and credential revocation.

## Integration gates

1. Implement the authenticated DII registrar call from MAS using the shared v0.2 registration frame and a fully qualified trusted transport.
2. Route login and session operations through MAS; DII must not mint or persist login sessions.
3. Move recovery and MFA credential lifecycle to MAS while preserving DII identity status and audit authority.
4. Add a compatibility migration that stops new writes to `identities.password_hash`, then a separately reviewed retirement migration after legacy credential migration is verified.
5. Prove all six DII storage/authority profiles with real isolated synthetic tenants, negative tests, cleanup and provenance.
6. Do not deploy or remove legacy credential paths until end-to-end MAS-backed flows pass.

## Safety

This change adds only a contract and tests. It does not change runtime composition, database schema, deployed services, Worker routes, secrets, AWS resources or production data. Existing DII credential code remains a known blocker until the integration stages above are completed.
