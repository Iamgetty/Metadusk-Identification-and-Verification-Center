# DII canonical first-party launch path

**Authority:** Owner-approved first-party standalone State Authority decision, 2026-12-27.  
**Status:** Refreshed 2026-12-29. The target architecture is selected; the executable first-party runtime and live end-to-end path are not yet complete. DII PR #604 is merged to `main` (commit `f0090e7e43b4060a9539f9d1618b78f77720ed7e`), and its post-merge workflow completed 12/12 checks successfully. This is source/CI evidence only; it does not mean production is deployed or ready.  
**This document supersedes:** the legacy PostgreSQL first-party installation path and the process-memory standalone preview as first-party production instructions.

## 1. The one target architecture

DII is the identity authority. The DII application is database-free. It uses the already-operated DII State Authority as its explicitly selected durable state plane. MAS remains an independent authentication product and owns credentials, authenticators, MFA/recovery, authentication sessions, token issuance, signing keys and JWKS. DII must never become a credential or session store.

The four customer-facing installation options are Standalone, Customer Database, Metadusk MIS and Delegated Customer Identity. The first three are persistence arrangements; Delegated Customer Identity is a separate identity-authority model whose customer provider and persistence integration must be qualified. The first-party standalone profile uses the State Authority internally; it is not a separate customer-facing option. The first-party standalone profile is not a customer PostgreSQL profile and must not silently fall back to any other provider.

The production request path is:

```
DII custom domain
    -> metadusk-dii-edge Worker
        -> DII-only VPC Service
            -> DII API on the existing DII EC2 host
                -> metadusk-dii-state-authority Worker
                    -> DII signer Worker
                    -> independent AWS audit-witness service

MAS (independent service)
    -> authenticated, versioned DII registration/authorization channel
    -> DII identity authority / State Authority

DII lifecycle outbox
    -> authenticated MAS lifecycle consumer
    -> MAS session and refresh-token revocation
```

The shared `metadusk-identity` Worker and its MTS binding are not the DII public entry point for this launch and must remain unchanged. TradeMate and MTS are outside this deployment.

## 2A. Current source/runtime mismatch

The repository does not yet implement the approved profile:
- `index.mjs` currently composes `standalone` with process-local registries, `delegated-production` with customer PostgreSQL, and `first-party-production` with PostgreSQL. There is no first-party State Authority application profile.
- The DII State Authority now has durable tenant-scoped organisation and membership operations (merged PR #574), plus a separate identity read/profile/lifecycle repository adapter and runtime factory (merged PR #576). These components are source-controlled and tested, but are not yet wired into the main `index.mjs` application composition.
- The main `IdentityService`, application registry, service-identity registry and authorization service are still not composed over the approved first-party State Authority provider. `AuthorizationService` now supports an optional durable policy registry, but the main app does not yet supply it. The first-party profile therefore remains unimplemented and must not start by falling back to process-local registries.
- Durable organisation and membership operations exist in the State Authority Worker. PR #579 (merged) adds durable non-secret application metadata. PR #580 (merged) adds durable non-secret service-principal metadata and versioned organisation authorization policies. PR #581 (merged) makes a configured durable policy authoritative in authorization decisions: exact subject/permission matching, explicit-deny precedence, default deny, and fail-closed behavior when the provider is missing or unavailable. PR #582 (merged) adds real Worker/SQLite Durable Object integration coverage for tenant isolation, owner checks, idempotency, optimistic versions, audit receipts and portable-route isolation.
- PR #584 (merged) adds durable tenant-scoped DII subject-reference resolution for person and service principals. PR #585 (merged) adds durable client/resource bindings and atomic authorization replay consumption to the same State Authority; both remain source-level provider work until the first-party HTTP composition and MAS contract are qualified.
- MAS credential-free registration and subject resolution now call `registerMasIdentity`, `resolveMasIdentity` and `consumeMasServiceNonce` through the dedicated `/internal/dii-state-authority/v1/dii/identity-state/` route. These operations are excluded from the portable-identity route. The Node provider uses `IDENTITY_DII_STATE_AUTHORITY_URL` and, in production, `IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE`; no separate MAS-owned State Authority URL or Worker is required.
- Registration persistence rejects duplicate normalized email within a tenant without disclosing the existing principal or subject reference. The email index is tenant-partitioned by the existing Durable Object boundary.
- The current main HTTP composition still constructs in-memory application and service-identity registries unless another existing provider is selected. It must not be reused by first-party DII. The State Authority adapters retain only non-secret application/service metadata and authorization policy, and their unified provider composition now includes identity, organisation, applications, service identities, policy, subject references, client/resource bindings and replay protection. PR #588 (merged 2026-12-28) adds file-backed Durable Object re-instantiation coverage for persisted MAS registration tombstones, DII identity deletion, consumed replay correlations, policy versions, service-identity revocation and disabled client/resource bindings. This is deterministic integration-test evidence, not a live Cloudflare restart, witness restore or production recovery drill. MAS remains responsible for credential provisioning, verification, rotation, MFA, sessions, access/refresh tokens and credential revocation. DII service-identity metadata revocation is not itself a MAS credential-revocation operation.
- PR #590 merged the State Authority-capable MAS authorization HTTPS runtime; PR #592 then updated the main loader to accept either PostgreSQL persistence or the unified DII State Authority runtime, with exactly-one-provider enforcement. The loader currently has no first-party State Authority caller in `index.mjs`, so this is a supported composition seam, not an activated listener. DII policy metadata and authorization decisions remain separate from MAS authentication, sessions and token issuance.
- The old `first-party-production` composition still constructs DII-local native identity/OAuth/OIDC services. That conflicts with MAS owning authentication sessions, token issuance and signing keys.
- PR #594 adds an opt-in DII metadata-only HTTP mode for application and service-principal metadata. It binds application/service creation to an organisation and owner, lists by organisation, and routes credential rotation back to MAS instead of creating local secrets. PR #595 adds organisation-scoped, permission-checked GET/PUT routes for versioned DII authorization policy with caller idempotency keys. PR #598 adds a first-party HTTP service composition factory that binds these State Authority providers and requires an injected, health-checked MAS authentication/session-validation service. It deliberately avoids the local password-hashing `IdentityService` and local sessions. PR #600 wires the explicit `first-party-standalone` path into `index.mjs`, adds release-gated preflight, mounts the existing State Authority-backed MAS registration and authorization listeners, and refuses database or process-memory fallback. The profile is implemented in source but is not deployable yet: the approved MAS authentication/token-verification module is not present, and production release approval/configuration remains separate. Do not add compatibility methods that recreate local secrets or sessions.
- The app containers do not expose the State Authority or MAS authorization runtime environment variables. PR #587 provides the protected bootstrap code. On 2026-12-29, the existing SSM State Authority URL was updated to the dedicated DII Edge Worker, and the protected host loader successfully wrote `/run/metadusk-dii/state-authority.env` (0600) and `/run/metadusk-dii/secrets/state-authority-token` (0400) on the existing DII host. The loader uses the regional IPv6-capable SSM endpoint (`https://ssm.eu-north-1.api.aws`), now source-controlled by merged PR #604. These files are not yet wired into a dedicated DII service unit or running container; the token-to-Worker match and live runtime health remain unverified.
- The State Authority Worker currently reports `dii-identity-state-runtime-conformance-pending`; this gate must remain fail-closed until the real provider conformance evidence is complete.

These are application-composition gaps to implement, not reasons to create another database or duplicate Worker. PR #574 and PR #576 advance the provider layer only; neither authorizes production profile activation or infrastructure cutover.

## 2. Runtime rules

The target runtime profile is **`first-party-standalone` with DII State Authority**. PR #600 implements this profile in source. It must not be enabled in production until the approved MAS authentication verifier, protected State Authority token file, mTLS trust modules, live provider conformance and explicit release approval are in place.

The eventual runtime must:
- use the State Authority for durable DII identity/lifecycle/proofing-reference/privacy/audit state;
- keep organisation relationships and authorization policy DII-owned and durable through an explicitly qualified provider path;
- use MAS for authentication and credentials; no local DII password verifier, authenticator, MFA/recovery secret, session, refresh token or access-token issuer;
- fail closed if the State Authority or MAS trust/authorization dependency is missing, unhealthy, stale or tenant-mismatched;
- have no process-memory, customer-PostgreSQL, MIS, or hidden KV/R2/DO fallback;
- expose only capabilities backed by qualified durable providers. Unimplemented capabilities must be disabled, not simulated with in-memory registries.

Do not set `IDENTITY_RUNTIME_PROFILE=first-party-production` for this architecture. That legacy profile selects customer PostgreSQL and legacy local authentication composition. Do not set `IDENTITY_RUNTIME_PROFILE=standalone` for production; that profile is explicitly process-local and non-durable.

## 3. Existing infrastructure — verified read-only on 2026-12-27

### Cloudflare

- `metadusk-dii-edge` exists as a dedicated DII Worker. It has `DII_BACKEND` (VPC Service) and `DII_STATE_AUTHORITY` (service binding to `metadusk-dii-state-authority`). Its Workers subdomain is enabled.
- The first-party Node runtime must call the State Authority through `https://metadusk-dii-edge.metadusk.workers.dev`; the edge strips `/internal/dii-state-authority` and forwards only through its dedicated State Authority service binding. Do not route first-party State Authority calls through the shared `metadusk-identity` Worker. The State Authority Worker has no direct public Workers subdomain.
- The DII State Authority runtime reads its service token from `IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE`, not a plaintext environment value in production. `npm run configure:dii-state-authority` fetches the existing SSM URL and SecureString in `eu-north-1`, refuses any URL other than the dedicated DII edge, writes the token to an owner-only 0400 file and writes a non-secret environment file. The production runtime refuses an environment-only token. The script does not update SSM, deploy Workers or print the token. A dedicated DII systemd unit must run this loader as the runtime user and consume `/run/metadusk-dii/state-authority.env`; the shared `metadusk-identity.service` is not modified or reused for DII. The Worker-side secret is configured, but the token match has not been tested; do not print, copy into Git, or expose either value.
- `metadusk-dii-state-authority` exists with its Durable Object namespace, signer service binding, State Authority service token, signer shared secret, qualification secret, and audit-witness token bindings.
- `metadusk-dii-signer` exists and is bound to the State Authority.
- The shared `metadusk-identity` Worker also has DII and MTS bindings. Preserve it and its MTS binding; do not use it as a shortcut for the dedicated DII route.
- The `metadusk-dii-production-vpc` Cloudflare Tunnel is healthy with four active connections. Its tunnel ingress configuration is the default 404 catch-all, consistent with using it as a private VPC connector rather than a public hostname route. The dedicated DII Worker subdomain is the public edge; do not add a public hostname to the tunnel as a shortcut.
- The only active Cloudflare zone returned by the account inventory is `trademate.cfd`. No Metadusk zone or dedicated DII custom-domain route was present. Do not publish DII on a TradeMate hostname. The DII custom domain must be supplied/connected before public custom-domain cutover.
- The deployed dedicated DII edge Worker source was not previously tracked in this repository. `apps/identity-core/cloudflare/dii-edge-worker.mjs` is now the source of record. It strips browser cookies from State Authority requests and strips State Authority `Set-Cookie` responses. The deployed Worker must be updated to this reviewed source under a separately authorized production change.

### AWS

- The existing DII EC2 host is `i-0ecdbd413082e2c08`, private address `10.80.1.64`, in `eu-north-1`; SSM is online.
- The DII tunnel connector is running. The DII API origin is not: no listener was present on the expected application ports.
- The independent witness Lambda `metadusk-dii-audit-witness-v3`, DynamoDB checkpoint table `metadusk-dii-audit-witness-v2`, and COMPLIANCE-retained archive bucket are already provisioned. Do not recreate them.
- The witness has a genesis checkpoint. The recorded evidence does not yet prove a valid live checkpoint advance, concurrent/rollback qualification, or a production-data isolated restore.
- The app-side State Authority settings exist in SSM Parameter Store: `/metadusk/dii/production/state-authority-url` (String) and `/metadusk/dii/production/state-authority-token` (SecureString, encrypted with `alias/aws/ssm`). The DII runtime role has scoped `ssm:GetParameter` and `kms:Decrypt` permissions. On 2026-12-29, the URL was updated and verified at parameter version 3 as `https://metadusk-dii-edge.metadusk.workers.dev`. The protected loader was run successfully on the existing DII host using the dual-stack SSM endpoint; it wrote the non-secret environment file and 0400 token file without displaying the secret. PR #604 source-controls the dual-stack endpoint change and is merged to `main`. No dedicated DII systemd unit or running container currently consumes these files; token-to-Worker matching and live State Authority readiness remain unverified. No new AWS secret or IAM permission was added.
- Five non-secret MAS authorization response-signing parameters are also present under `/metadusk/dii/production/mas-authorization/` (algorithm, key ID, KMS key ID and public-key encodings), with a dedicated KMS signing permission on the DII runtime role. Neither running container exposes `IDENTITY_MAS_AUTHORIZATION_ENABLED` or `IDENTITY_MAS_AUTHORIZATION_TRUST_MODULE`. The current source still requires PostgreSQL to load the MAS authorization runtime, so these provisioned signing settings are not connected to the approved first-party profile. Preserve the existing key; do not rotate or replace it as part of this source cleanup.
- The expected `/etc/metadusk-dii` configuration directory is absent. The release directory on the host does not contain the application release bundle/Compose configuration.

### DII application containers

- `metadusk-dii-identity-production` is exited. Its recorded startup preflight belongs to the old KMS/PostgreSQL production profile.
- `metadusk-dii-identity-launch-candidate` is a staging image, not a production release; it repeatedly fails startup and must not be promoted.
- The stopped production container is configured as `first-party-production` + `postgres`, `IDENTITY_DATABASE_OWNER=customer`, and the shared `metadusk-identity` issuer; it binds `HOST=127.0.0.1` on port 8788. Its port is not published to the host, so it cannot be assumed reachable through the Cloudflare VPC Service; the VPC target and container bind/publish mode must be reconciled.
- The launch candidate is explicitly `NODE_ENV=staging`, `IDENTITY_PERSISTENCE=postgres`, `IDENTITY_AUTO_MIGRATE=true`, and has restarted more than 3,100 times. It exposes only a container port (`8788/tcp`), not a host-published origin. It must not be promoted; verify the VPC Service's actual target before designing the final bind/publish configuration.
- The two healthy release-preview containers are `NODE_ENV=staging` and `IDENTITY_PERSISTENCE=memory`; they are process-local previews, not production candidates.
- The host must end with one canonical DII application container and its explicitly required DII-only dependencies. Staging, preview and failed production containers are cleanup candidates only after their image/config/mount provenance and rollback relevance are recorded. Do not remove them as part of a source-only PR.

## 4. Cross-repository integration

The MAS repository is `Iamgetty/Metadusk-Authentication-System`. MAS remains independent; it is not moved into DII.

Source building blocks exist in MAS for DII registration transport, subject trust, lifecycle event verification and durable PostgreSQL session/revocation repositories. However:
- `api/contracts/dii-mas/v0.1` is explicitly a draft logical message contract, not an approved production API;
- MAS PR #20 (access-token/JWKS) and PR #19 (session/refresh contract gates) remain draft and unmerged;
- MAS PRs #22 and #23 (bounded/compact DynamoDB integration) remain draft; PR #26 (D1 sessions/refresh) remains draft and unqualified. These are proposals, not approved production persistence dependencies;
- MAS PR #27 is merged only into the separate D1 auth-state feature branch, not `main`; MAS PR #28 remains open. Neither establishes a deployable production issuer on `main`;
- MAS PRs #46–#52 are now merged to MAS `main`: they add a fail-closed DII lifecycle revocation consumer, PostgreSQL lifecycle fencing, password-authentication fencing, durable MAS sessions, durable refresh rotation and atomic DII credential revocation, and a concurrency fix preventing credential creation from escaping DII revocation. These are source-level repository changes; they do not establish that a production MAS service is deployed or that live DII-to-MAS delivery is operating.
- MAS `main` still has no deployable production authentication HTTP service, approved access-token/JWKS issuer, or production signing/key-custody profile. MAS PR #19 (session/refresh contract gates) remains draft because the maximum accepted rotation transaction and identifier key-boundary require a safe capacity/compatibility resolution and real-DynamoDB qualification. MAS PR #20 (RFC 9068 access-token/JWKS proposal) remains draft; its JWT algorithm, issuer, audience, lifetime, key custody and JWKS overlap/cache policy are not approved. The RFC 9421/9530 Ed25519 HTTP message-signature decision does not approve the separate JWT signing algorithm.
- The DII/MAS v0.1 registration path still needs the jointly approved production service-channel and runtime contract, including service-principal registration/subject binding, authenticated delivery and acknowledgement. The DII lifecycle consumer exists as a module, and MAS has merged its receiving/revocation source, but no live authenticated delivery/acknowledgement path between deployed services has been demonstrated.

Use the approved mTLS + RFC 9421/RFC 9530 service-channel direction for the DII service-to-service work. Do not infer or invent JWT algorithms, issuer/audience values, token lifetimes, JWKS policy, endpoint URLs or credential custody. Finalize the MAS-owned runtime contract and its deployable service independently in the MAS repository, then connect DII to that contract.

## 5. Single implementation and launch sequence

### Latest source milestones

- DII PR #587 merged: protected SSM SecureString bootstrap and owner-only runtime token-file loading. No SSM parameter, systemd unit, Worker or production runtime was changed.
- DII PR #588 merged: deterministic State Authority persistence/re-instantiation coverage, including privacy deletion tombstones, replay state, policy versions, service-identity revocation and disabled client/resource state. This does not replace a live Cloudflare restore or independent AWS witness recovery drill.
- DII PR #591 merged: defines and tests the `first-party-standalone` storage boundary. It requires `persistenceMode=state-authority` and rejects memory, PostgreSQL and database ownership. It does not enable the profile in `index.mjs`.
- DII PR #592 merged: main MAS authorization loader accepts the unified State Authority runtime as an alternative to PostgreSQL. No first-party profile currently passes that runtime into the loader.
- DII PR #594 merged: opt-in metadata-only application/service HTTP routes bind metadata to organisations and owners and keep credential rotation in MAS. The mode is not activated by the main runtime.
- DII PR #595 merged: organisation-scoped, permission-checked, versioned authorization-policy HTTP routes with mandatory request idempotency. The policy provider is not yet injected by the main runtime.
- DII PR #596 merged: first-party application and service metadata creation now requires caller idempotency keys and derives stable tenant-scoped record IDs, preventing duplicate records on retries.
- DII PR #598 merged: a first-party HTTP composition factory binds durable State Authority providers and an injected MAS authentication verifier, sets all legacy credential/token and metadata-only route flags, and contains no local password-hashing or session implementation. The main entrypoint does not yet activate it.
- DII PR #600 merged: `index.mjs` now has an explicit database-free `first-party-standalone` startup path. It composes State Authority providers, loads a trusted MAS authentication verifier, mounts the mTLS MAS registration/authorization listeners, and keeps release approval and production configuration gated. No production runtime was started or changed.
- DII PR #604 merged 2026-12-29: the SSM bootstrap uses the IPv6-capable regional dual-stack endpoint, with a regression test covering both SSM reads. All 12 post-merge checks passed. This does not deploy or activate the runtime.
- MAS PR #28 merged: legacy DynamoDB session/refresh key builders now reject oversized UTF-8 partition/sort keys before I/O. This is a request-time safety guard, not a migration to the bounded-v1 key layout or full PR #19 adapter qualification.
- MAS PRs #46–#52 merged to MAS `main`: DII lifecycle fencing, PostgreSQL sessions/refresh rotation and atomic credential revocation source. A production MAS HTTP service, approved JWT/JWKS contract and live cross-service channel remain unqualified.


1. **Retire the wrong runtime path.** Stop treating the old PostgreSQL `first-party-production` and process-memory `standalone` profiles as first-party production. Preserve customer-owned PostgreSQL for customer-selected storage modes; do not use it for first-party standalone.
2. **Complete MAS as an independent service.** Preserve the merged PostgreSQL session/refresh and DII lifecycle-revocation work on MAS `main`. Resolve the open PR #19 DynamoDB capacity/key-compatibility gate only if that adapter remains selected; do not make it a DII first-party persistence dependency. Jointly approve the access-token/JWKS contract currently proposed in PR #20, including issuer, audience, token lifetime, JWT algorithm, key custody and JWKS rotation/cache policy. Finalize the authenticated person/service-principal registration and authorization channel. Deliver and qualify the deployable MAS authentication HTTP service on its own approved zero-cost architecture. Do not use unqualified DynamoDB/D1 branches or invent contract values.
3. **Complete the DII runtime composition.** Source wiring is merged in PR #600: the explicit `first-party-standalone` profile composes identity, organisation, application, service-identity and policy providers over the dedicated State Authority and requires a trusted MAS authentication verifier plus the existing mTLS registration/authorization listeners. Remaining work is the approved MAS authentication module and live provider conformance. Keep local DII credential/session/token issuance and all process-memory, PostgreSQL, MIS or hidden-storage fallback disabled.
4. **Qualify the real State Authority.** Prove authenticated signer and witness calls, valid checkpoint advance, tenant isolation, idempotency/replay, concurrent writers, status freshness, restart/object-recreation recovery, privacy export/deletion, and isolated restore against a non-empty synthetic tenant. Keep the runtime fail-closed until the evidence passes.
5. **Build one immutable DII release.** Publish the exact source SHA, provenance and SBOM. Install one root-owned protected runtime configuration on the existing DII host. It must select the new State Authority profile, load the approved app-side State Authority credential securely, use no customer database, and start one DII API listener on the configured private origin.
6. **Connect the dedicated edge.** Deploy the repository-tracked `dii-edge-worker.mjs` with cookie isolation. Point the existing DII-only VPC Service at the verified DII private origin. Add the approved DII custom domain/route. Leave the shared Worker, MTS binding, MTS VPC Service, TradeMate domain, and TradeMate infrastructure unchanged.
7. **Run one end-to-end launch smoke.** Verify MAS registration -> DII identity/service-subject creation -> DII subject resolution and policy decision -> status transition -> MAS session/credential revocation -> acknowledgement -> audit receipt/witness verification -> privacy export/deletion. Verify the public DII custom domain, private origin isolation, readiness and rollback.
8. **Launch.** Only after the exact image, real provider checks and end-to-end smoke pass should the DII custom domain receive production traffic.

## 6. Explicitly obsolete for this launch

The following artifacts describe earlier, incompatible first-party profiles. They are retained as historical/customer-mode material until their references are safely removed; they are not the canonical launch instructions:
- `apps/identity-core/deploy/DII-FIRST-PARTY-PRODUCTION-INSTALLATION.md`
- `apps/identity-core/deploy/docker-compose.first-party-production.yml`
- `apps/identity-core/deploy/docker-compose.first-party-egress-production.yml`
- `apps/identity-core/deploy/identity-first-party-production.env.example`
- `apps/identity-core/deploy/scripts/deploy-dii-first-party-production.sh`
- `apps/identity-core/scripts/qualify-first-party-production.mjs`
- `apps/identity-core/deploy/DII-STANDALONE-INSTALLATION.md`
The unreferenced `identity-standalone-production.env.example` process-memory production template was removed in this consolidation because it advertised a non-durable profile as a production configuration.

Do not run the old first-party deployment helper or use its PostgreSQL Compose overlay for the approved State Authority profile. Do not delete shared signer/witness resources, production backups, Worker namespaces, or any MTS/TradeMate resource as part of code cleanup.

## 7. Change-control boundary

Source and test changes can be prepared in reviewed PRs. Production secret creation/rotation, Worker deployments or binding changes, Durable Object namespace mutations, AWS resource changes, VPC Service updates, DNS/custom-domain routes, traffic cutover, database operations, and MTS/TradeMate mutations remain separate explicitly authorized actions. This document does not authorize those operations.
