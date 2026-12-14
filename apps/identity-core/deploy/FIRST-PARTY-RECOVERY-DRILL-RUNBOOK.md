# DII first-party production recovery drill runbook

**Status: READY FOR CONTROLLED DRILL DESIGN; NOT EXECUTED.** This runbook does not authorize a production restore, customer database access, traffic cutover, credential rotation, or destructive operation.

## 1. Purpose and boundary

Qualify whether first-party DII can recover safely from a customer PostgreSQL failure or rollback without resurrecting revoked sessions, OAuth credentials, recovery tokens, MFA state, or signing authority.

All initial exercises must use an isolated non-production restore target, synthetic identities, synthetic tokens and non-production keys. The target must have no production hostname, route, tunnel, Worker binding, customer egress, or public token-issuance path.

MTS remains outside this DII database recovery scope.

## 2. Required participants and approvals

Before a drill, record:
- customer database owner/DBA;
- DII service owner and recovery operator;
- security incident commander;
- AWS KMS/IAM owner;
- Cloudflare/email provider owner;
- privacy/legal contact;
- independent observer or reviewer.

Require dual approval from the customer database owner and DII/security owner. The drill change record must define the backup identifier, recovery point, isolated target, permitted network paths, RTO/RPO objectives, test identities, stop conditions and cleanup owner.

## 3. Preconditions

Do not start unless all are true:
- the customer has supplied an approved backup/restore artifact or isolated restore point;
- backup checksum and encryption metadata are available;
- the backup decryption key is accessible through approved key custody;
- target PostgreSQL major version and required extensions are supported;
- the target is isolated and has no production route;
- customer migrations and their checksums are known;
- the DII runtime role is separate from the migration/owner role;
- test KMS keys and synthetic email configuration are available;
- no production credentials or personal data are copied into test fixtures;
- stop/rollback contacts are reachable.

## 4. Drill procedure

### A. Establish and verify the recovery point
1. Record backup identifier, source environment, creation time, database version and declared recovery point.
2. Verify backup checksum/signature and encryption metadata before restore.
3. Record the backup age and calculate the candidate RPO.
4. Confirm the target is isolated and empty or explicitly disposable.
5. Restore only to the isolated target under the customer DBA's approved procedure.

### B. Verify database integrity and DII compatibility
1. Confirm PostgreSQL version, extensions, collation and required settings.
2. Verify constraints and foreign keys.
3. Verify the ordered migration ledger and SHA-256 checksums against the release manifest; do not let the DII runtime apply migrations.
4. Verify the runtime role is non-owner, non-superuser, cannot create/alter schema objects, and cannot bypass RLS.
5. Verify RLS is enabled and forced on all required tenant-scoped tables.
6. Run tenant isolation and cross-tenant negative tests with synthetic tenants only.
7. Record sanitized query results and elapsed time.

### C. Reconcile identity and revocation state
A database snapshot may predate revocations or password changes that occurred after the backup. A restore must not make those credentials valid again.

1. Keep authentication, session creation, token issuance, OAuth authorization and federation disabled.
2. Compare the restored state with the approved authoritative revocation/change checkpoint that is independent of the restored snapshot.
3. Verify identity suspension/closure, password-reset invalidation, email-verification single-use, TOTP replay state, recovery-code consumption, session revocations, OAuth code redemption, refresh-token family revocation, application/service-identity token versions and federation revocations.
4. If a complete monotonic reconciliation source is unavailable, do not re-enable authentication or token validation. Escalate for an approved recovery decision.
5. Where the approved recovery plan requires global invalidation, execute it only in the isolated target first and prove that all pre-recovery sessions, refresh tokens, recovery links and affected signing keys are rejected.
6. Verify revocation and recovery state remains consistent across two independent DII instances.

### D. Verify cryptographic and provider recovery
1. Confirm KMS key identifiers, key states, key specs, tenant/namespace/purpose tags and effective role/key-policy access.
2. Verify the active and next/previous public-key set and JWKS overlap.
3. Verify a synthetic JWT signature against the published public JWK.
4. Verify rotation and retirement behavior without deleting production or staging keys.
5. Verify MFA encryption-key availability using synthetic encrypted test material; do not export key bytes.
6. Verify the Cloudflare relay's authenticated provider-health endpoint without sending a customer email.
7. Verify PostgreSQL distributed rate limiting remains shared across instances.
8. Simulate unavailable KMS, revocation state, rate limiter and email relay; confirm dependent operations fail closed.

### E. Measure recovery objectives
1. Record restore start/end timestamps and operator actions.
2. Calculate actual RTO from declared incident start to verified service readiness in the isolated target.
3. Calculate actual RPO from the latest recoverable committed state.
4. Record manual intervention, failed steps, retries and dependencies.
5. Compare results with customer-approved RTO/RPO. A missed objective is a finding, not a reason to alter the measured result.

### F. Close the drill
1. Keep the restored environment isolated and shut down test token issuance.
2. Export only sanitized logs, check IDs, timestamps, checksums, test counts and measured RTO/RPO.
3. Remove synthetic test data and destroy the isolated target only under its approved cleanup procedure.
4. Revoke temporary test credentials and confirm test KMS keys remain separate from production keys.
5. Record unresolved gaps and assign owners/dates.
6. Obtain customer and security sign-off; submit the evidence pack to the independent reviewer.

## 5. Stop conditions

Stop and keep the target isolated if:
- backup integrity or encryption verification fails;
- migration checksum drift or unsupported schema is detected;
- the runtime role has owner/superuser/RLS-bypass privileges;
- tenant isolation tests fail;
- any previously revoked synthetic credential becomes usable;
- KMS signing succeeds with an unapproved role or key;
- required revocation state is unavailable;
- any sensitive production data or secret enters the test environment;
- any network path reaches production unexpectedly.

## 6. Evidence record

Record in the restricted change ticket:
- drill ID and approvals;
- repository commit and release manifest;
- backup identifier and recovery point;
- target database version and region;
- migration checksum result;
- role/grant and RLS result;
- revocation reconciliation source and outcome;
- KMS role/key identifiers and sanitized policy evidence;
- synthetic session/OAuth/MFA tests;
- provider health results;
- RTO/RPO and deviations;
- findings, owners, due dates and retest references;
- cleanup confirmation and sign-off.

Do not attach database URLs, passwords, customer records, raw tokens, recovery codes, MFA secrets, private keys, or unredacted provider responses.

## 7. Current release gate

No customer restore has been run in this task. The current repository inventory says AWS RDS/AWS Backup discovery was denied by an Organizations SCP and no successful restore evidence was found in reviewed DII paths. The customer must confirm the authoritative database and backup owner before a drill is scheduled.

A successful isolated drill is necessary but not sufficient for release. Independent security/privacy review must examine the recovery evidence, and all critical/high findings must be remediated and retested.
