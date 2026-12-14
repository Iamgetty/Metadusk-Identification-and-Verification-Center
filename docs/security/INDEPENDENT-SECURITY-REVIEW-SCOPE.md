# Independent security and privacy review — DII first-party production

**Status: NOT COMMISSIONED / NOT COMPLETED.** This document defines the independent assessment required before first-party production launch. It is not an audit report, penetration-test result, certification, or approval.

## Independence requirement

The reviewer must be an external security firm or qualified assessor who did not design, implement, operate, or approve the DII production release under review. Metadusk internal reviews, automated CI, code-owner approval, and vendor configuration checks do not satisfy this requirement.

The review engagement must define:
- named lead assessor and firm;
- independence/conflict-of-interest declaration;
- exact repository, commit, environment and assessment dates;
- scope, exclusions, permitted test methods and rules of engagement;
- secure evidence exchange and retention/deletion terms;
- escalation path for critical findings;
- retest and closure criteria.

No production data, customer passwords, bearer tokens, recovery codes, MFA secrets, identity evidence, private signing keys, or provider secret values may be shared with the reviewer.

## Required assessment scope

### 1. Architecture and authority boundaries
- Confirm delegated identity and first-party Metadusk authority are independent, explicit modes.
- Verify delegated mode does not create shadow credentials or assume password, MFA, recovery, or deletion authority.
- Verify first-party mode owns registration, password lifecycle, email verification, MFA, recovery, sessions and account status.
- Verify authority selection is independent from standalone/customer-PostgreSQL/MIS persistence selection.
- Review tenant isolation and cross-tenant access boundaries across API, DB, OAuth, metadata and audit surfaces.

### 2. Authentication and identity lifecycle
- Registration, email verification, password policy and password change.
- Password reset single-use, expiry, replay, concurrency and invalidation of existing sessions.
- TOTP enrollment, replay prevention, MFA disable and recovery-code single-use.
- Session creation, expiry, rotation, logout, revocation and cross-instance consistency.
- Account suspension, closure, pending deletion and cancellation.
- Enumeration resistance, abuse controls, distributed rate limiting and lockout behavior.

### 3. OAuth, OIDC and federation
- Authorization code flow, PKCE, redirect URI validation, state/nonce and client authentication.
- Authorization-code single-use and concurrency.
- Refresh-token rotation, reuse detection, family revocation and access-token invalidation.
- Issuer, audience, key identifier, algorithm and JWKS validation.
- Federation resource ownership, consent, scopes and revocation.
- Clock skew, cache lifetime, key overlap and fail-closed behavior.

### 4. Database, migrations and privacy
- Customer PostgreSQL TLS chain and hostname verification.
- Runtime role least privilege, schema ownership, grants, RLS and tenant-scoped queries.
- Customer-controlled migration procedure, ordered ledger and checksum drift detection.
- Transaction boundaries, concurrency invariants and restore behavior.
- Data minimization, retention, deletion, audit actor references and personal-data exposure through logs/traces/errors.
- Confirm runtime never applies customer migrations or silently falls back to process-local state.

### 5. Cryptography and workload identity
- AWS KMS Ed25519 key type, key usage, tenant/namespace/purpose tags and policy scope.
- IAM trust restricted to the exact OIDC issuer, audience and subject.
- Temporary credentials only; no long-lived keys or EC2 instance-profile fallback.
- Signing input validation, signature verification, key rotation, JWKS overlap and compromised-key retirement.
- MFA encryption key custody, permissions, rotation and recovery.
- Cloudflare Access service-token handling, OIDC issuer/token endpoint origin alignment and relay assertion validation.

### 6. Email relay and external providers
- Cloudflare Worker authentication and least-privilege secrets.
- Relay authorization, body digest binding, purpose restrictions, payload limits and idempotency.
- Resend configuration, verified sender domain, provider error handling and recipient-data minimization.
- No direct Resend credential in DII runtime or host.
- Provider unavailability and delivery-health failure modes.

### 7. Runtime, supply chain and operations
- Container/systemd hardening, private origin, network egress, health checks and graceful shutdown.
- CI gates, dependency review, SBOM, artifact provenance and secret scanning.
- Logging, metrics, alerting, audit immutability and incident response.
- Backup/restore, RTO/RPO, revocation reconciliation and credential non-resurrection.
- Production release gates and separation of duties.

## Assessment methods and safety

The assessor may use source review, architecture review, configuration review, static analysis, dependency review, and controlled dynamic tests against an isolated environment populated only with synthetic identities and non-production keys.

Any penetration test, fuzzing, load test, destructive test, provider test, or cloud-control-plane test must be explicitly included in the signed rules of engagement. No live customer identity processing, production route activation, real email delivery, production KMS key creation/rotation/deletion, or production restore is authorized by this document.

## Evidence pack

Provide a restricted, redacted evidence pack containing:
- exact commit SHA and release candidate manifest;
- architecture and threat-model diagrams;
- authority/persistence decision contract;
- API and OAuth/OIDC protocol contracts;
- migration manifest and checksum-verification output;
- PostgreSQL role/RLS qualification results from an isolated customer-like environment;
- concurrency and replay test results;
- sanitized KMS key metadata, IAM trust and key-policy documents;
- Cloudflare Access application/policy metadata and Worker secret names only;
- sanitized relay health evidence and synthetic delivery result, if separately approved;
- CI results, dependency/SBOM artifacts and Gitleaks result;
- incident response and recovery runbooks;
- isolated backup/restore drill results with RTO/RPO and revocation-reconciliation evidence.

Never include secret values, raw private keys, passwords, recovery codes, bearer tokens, customer database URLs, identity records or unredacted provider payloads.

## Finding severity and release criteria

- **Critical:** exploitable compromise of identity authority, cross-tenant access, signing authority, authentication bypass, sensitive-data exposure, or credential resurrection. Blocks release.
- **High:** material weakness in authentication, authorization, key custody, tenant isolation, recovery, or privacy controls. Blocks release.
- **Medium:** requires documented risk acceptance by the accountable owner, mitigation, due date and regression/retest plan before launch.
- **Low/Informational:** track with owner and disposition.

The final report must include executive summary, scope and exclusions, methods, findings with evidence and reproducibility, severity rationale, remediation recommendations, retest status, residual risk and explicit assessor conclusion. All critical/high findings must be remediated and independently retested before release.

## Current disposition

No independent reviewer has been engaged and no independent security/privacy assessment is complete. Do not describe DII as audited, certified, penetration-tested, or independently approved until a signed final report and retest evidence are recorded.
