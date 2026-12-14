# DII standalone installation (no connected database)

**Status: not production-qualified. Do not deploy this profile to production.**

Choice 1 remains a first-class DII product choice: no customer database and no Metadusk MIS are connected, and identification capability must equal the other storage choices. The current standalone runtime is only a development/qualification preview. It uses process-local identity, session and metadata state; it disables OAuth/OIDC token issuance and federation; and its process-local state is lost on restart. Those limitations do not redefine the product requirement. They are implementation gaps.

## Required implementation before production

The no-database profile must complete the same identity and identification workflows as customer-database and MIS modes, including:

- identity registration, proofing/verification and authentication;
- MFA enrollment, challenge, recovery and compromised-factor replacement;
- identity/profile lifecycle, status, credential loss and recovery;
- session expiry and revocation with secure cross-request semantics;
- OAuth/OIDC authorization, consent, token validation and revocation where enabled;
- privacy-governed audit/history, export and deletion;
- tenant isolation, abuse controls, signing and key rotation.

The implementation must use a documented portable-credential/cryptographic authority model. It must not use process memory as durable state or quietly add a DII-owned database, customer database connection, MIS, KV store, object store, cache or unapproved persistence vendor. Credential custody, account recovery, revocation and audit evidence must have explicit safe semantics. The same synthetic conformance suite must pass across all three modes.

## Current safety behavior

- Production startup with IDENTITY_RUNTIME_PROFILE=standalone fails closed with STANDALONE_PARITY_NOT_QUALIFIED.
- The installation configuration generator refuses to create a standalone production environment file until parity is implemented and qualified.
- Existing local/staging preview tests are not production qualification evidence.
- Do not bypass these guards by changing the profile name, adding hidden persistence or setting a self-asserted qualification environment variable.

## Qualification sequence

1. Complete the no-database identity/credential, MFA/recovery, lifecycle, session/revocation and audit design.
2. Implement portable credential and authenticator flows with signing and key rotation.
3. Add fresh-process, multi-instance, replay, recovery, revocation, privacy and tenant-isolation tests.
4. Run the shared identity/identification conformance suite against standalone, customer-owned PostgreSQL and MIS test environments.
5. Complete independent security/privacy review and release qualification.
6. Only then remove the production guard in a reviewed change backed by exact-head CI and test evidence.

Choice 2 remains available through customer-owned database adapters after customer schema, TLS, least-privilege, RLS, checksum and recovery qualification. Choice 3 remains under development until MIS is production-ready. Neither is a dependency for completing Choice 1.
