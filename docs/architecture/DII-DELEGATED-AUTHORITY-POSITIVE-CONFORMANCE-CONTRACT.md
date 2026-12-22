# Delegated authority positive conformance contract

**Status:** implementation contract proposal; not a qualification result.  
**Target profile:** customer-owned database × delegated identity authority.  
**Architecture invariant:** the customer remains authoritative for account creation, credentials, lifecycle, sessions and customer data. DII must not create a shadow identity or persist customer credential material.

## Why the existing runner is insufficient

The current customer identity-provider runner starts with a pre-existing synthetic subject. It proves that the adapter can authenticate and resolve that subject, and that DII rejects local registration and status mutation. Those are useful boundary checks, but they do not prove that the customer application can create an identity or execute lifecycle transitions.

A TradeMate-specific process harness now exists in `apps/identity-core/conformance/trademate-customer-identity-harness.mjs`. It is restricted to a local `trademate_test` database and requires distinct `postgres`, `trademate_app`, and `trademate_identity_login` connections; the latter must explicitly `SET ROLE trademate_identity`. The evidence mappings remain incomplete until this harness executes successfully against the real TradeMate migrations in CI. Do not treat a DII rejection, a profile update, a service shutdown, or in-memory unit tests as provider-backed evidence.

## Test harness boundary

The runtime provider contract remains version 2.0.0. Do not add registration or lifecycle writes to DII's runtime identity service. Instead, the isolated conformance provider module must expose a separate, test-only harness alongside its runtime provider:

- `createSyntheticIdentity({ runId, tenantId, email, displayName }, context)` creates one disposable identity through the customer's own registration path and returns only its opaque subject.
- `setSyntheticIdentityStatus(subject, status, context)` uses TradeMate's real account-deletion request and cancellation functions for the reversible suspended/restored states. For closure, the harness accelerates only the disposable row's due date and executes the worker's reviewed SQL operation sequence under `SET LOCAL ROLE trademate_worker`, then verifies anonymization. This is a test-only execution of the worker SQL/privilege path; it does **not** invoke `apps/api/scripts/process-account-deletions.js` itself. The production worker entrypoint remains dry-run by default and requires separate permanent-execution and legal-approval flags. The 30-day schedule is accelerated only in the disposable local test database.
- `createSyntheticSession(subject, context)` issues an opaque, short-lived session for the disposable identity entirely inside the isolated customer test harness. This avoids sending passwords or credential verifiers through DII for this scenario.
- `deleteSyntheticIdentity(subject, context)` finalizes the disposable account through TradeMate's account-deletion worker, scrubs remaining one-time verifier rows, and verifies anonymization. The user row and immutable audit history are intentionally retained because TradeMate preserves referential integrity and does not permit mutation of audit events.
- `getIdentity`, `verifySession`, and `revokeSession` remain the existing runtime provider operations exercised through the DII adapter. The runner must not invoke password authentication.

These harness methods are not exposed on DII HTTP routes, are not part of the runtime provider contract, and must never be enabled by production runtime configuration. The conformance CLI must fail closed if the harness is absent or if its provider factory is not running against an explicitly reserved synthetic tenant.

## Positive registration scenario

1. Verify explicit operator authorization, staging/test mode, reserved tenant, and a unique run ID.
2. Invoke the customer's own synthetic-registration harness; do not call `identityService.register` to create the account.
3. Read the returned subject through the provider and assert the identity exists, is active, and is scoped to the selected tenant; verify the same subject cannot be read under a second synthetic tenant.
4. Issue an opaque synthetic session inside the test-only customer harness, then verify it through the existing DII adapter and assert the resulting DII identity ID encodes the same tenant and subject. No password or credential verifier is supplied to DII.
5. Verify no password, password hash, recovery secret, MFA seed, or customer session persistence has crossed into DII.
6. Clean up the disposable identity in a `finally` path; report cleanup failure as a failed check requiring operator attention.

A passing negative assertion that DII refuses to register a delegated identity remains a separate boundary check. It is not the positive registration result.

## Positive lifecycle scenario

1. Create and authenticate the disposable identity using the registration scenario.
2. Through the customer's test harness, transition the identity from active to suspended.
3. Assert provider lookup reports suspended and DII adapter authentication rejects the existing session; verify the session is revoked or otherwise unusable.
4. Transition the same fixture back to active and verify only a newly issued customer session authenticates.
5. Request deletion again, accelerate only the disposable test row's due date, execute the customer deletion-worker transaction under `trademate_worker`, and assert the anonymised closed identity cannot authenticate.
6. Assert that the DII adapter's own status-mutation method remains rejected with the delegated-authority boundary error.
7. Delete the disposable fixture using customer-owned deletion-worker anonymization; record cleanup outcome without including PII or tokens in the report.

The harness must prove the customer authority's own registration, deletion-request, cancellation and worker-finalization paths, plus the DII adapter's enforcement of the resulting authoritative status. It must not issue a direct DELETE against `users`: the immutable audit-event foreign key intentionally preserves the anonymized user row. It does not claim that TradeMate currently exposes a separate general-purpose account-suspension endpoint; the pending-deletion state is conservatively mapped to DII `suspended` because TradeMate revokes all sessions while the cancellation window is open.

## Required safety properties

- All writes are limited to a reserved synthetic tenant and unique disposable subjects.
- No production credentials, real customer identities, or live tenant identifiers may be supplied.
- The harness module path is absolute and allow-listed. Its configuration is loaded from a separate owner-only, non-symlink file (mode 0400/0600); the delegated runner child receives no other provider credentials or unrelated environment settings. Provider-side secrets remain inside the isolated harness and are cleared after execution.
- The child process receives only allow-listed environment values; write authorization is explicit and is never enabled by the runner.
- Reports contain check IDs, pass/fail, opaque run ID and source-run metadata only. No email, subject, tenant ID, credentials, session tokens, provider exception messages or raw claims.
- Cleanup is mandatory and its failure makes the run fail. TradeMate's anonymized user row and immutable audit history are retained by design; no live PII or authentication secrets may remain.
- No fake provider, in-memory fixture, manually authored report or mocked lifecycle call can qualify a customer-owned profile.
- The runner remains evidence-only: `evidenceAuthenticated=false` and `productionQualified=false`.

## Evidence mapping rule

Only after a process-backed runner executes both positive scenarios against the configured customer-owned provider may the evidence normalizer mark the mapped checks as observed passes:

- `identity.registration` to positive customer registration, read-back, cross-tenant denial and DII subject-binding checks plus the separate DII no-shadow-registration boundary check.
- `identity.lifecycle` to TradeMate deletion-request/cancellation/worker-finalization transitions, authoritative read-back, existing-session rejection, fresh-session issuance after restoration, DII-local lifecycle-mutation rejection, and cleanup checks.

The exact check IDs must be fixed in the runner allow-list and covered by unit tests that reject missing, duplicate, failed and unexpected checks. A unit test of the normalizer alone is not provider evidence.

## Implementation sequence

1. Implement and CI-execute the TradeMate-specific local PostgreSQL harness. The module is test-only and does not change TradeMate runtime APIs or database migrations.
2. Extend the CLI to require the harness and execute positive registration/lifecycle scenarios.
3. Add tests for authorization failure, wrong tenant, duplicate subject, invalid transitions, stale-session rejection, cleanup success/failure and secret redaction.
4. Add only the harness module/config-file selectors to the process runner allow-list; launch the delegated runner with an isolated child environment and read provider secrets from the protected harness config file.
5. Add exact evidence mappings only for checks emitted by the new runner.
6. Run the real customer-owned delegated staging cell with an explicitly authorized synthetic tenant and provider-side test configuration. Until that run exists, the shared checks remain incomplete and the profile unqualified.

## Explicit non-goals

This proposal does not change DII runtime APIs, credential ownership, database ownership, MAS, MTS, Cloudflare, AWS, production routing, or deployment configuration. It authorizes no production action and introduces no infrastructure or recurring cost.
