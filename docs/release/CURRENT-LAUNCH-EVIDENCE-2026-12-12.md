# DII and MTS Launch Readiness Evidence — 2026-12-12

**Status:** Read-only engineering and deployment reconciliation. This document is not production approval, a security assessment, or authorization to deploy or activate routes.

## 1. Scope and authoritative decisions

The initial launch scope is **Metadusk Identity (DII) and Metadusk Trust Services (MTS)**.

- Persona sandbox integration is complete (user-confirmed). It is not a pending integration task.
- Smile ID is outside the current launch scope. No Smile ID country, credential, sandbox or partner-approval task is included here.
- TradeMate onboarding and its customer-specific infrastructure are post-launch. TradeMate is intended to become the first customer after DII/MTS launch; it is not a launch prerequisite.
- The dedicated Cloudflare DII signer Worker is already configured. Do not repeat key provisioning.
- DII and MTS retain separate service and data boundaries behind the existing shared non-production Cloudflare entry point.
- MTS remains transient and database-free. Initial DII launch uses the delegated, database-free profile. Metadusk first-party authority/account lifecycle and its PostgreSQL-coupled account-security profile are deferred and are not initial launch dependencies.

## 2. Repository baseline and CI

- Repository: `Iamgetty/metadusk-identity`
- `main`: `5335423811f296b81fc1cb4231e227623a027849`
- Verification Platform CI run `48981745927`: **12/12 jobs passed**, including Identity Core tests, MTS production-image isolated runtime qualification, both SDK typechecks, container/Compose validation, x86_64/aarch64 parser seccomp checks, secret/dependency/SBOM checks, and the production-release-gate job.
- The successful release-gate job confirms the release remains gated; it does not approve production.

### Open pull requests

| PR | Current state | Exact head | Evidence / disposition |
|---|---|---|---|
| [#218 — Coordinate bounded MTS shutdown](https://github.com/Iamgetty/metadusk-identity/pull/218) | Draft, open, unmerged | `e9780e68deee6493aabafd98fe4988534c657186` | Verification Platform CI `48985688436`, signer configuration `48985688538`, and staging smoke `48985688439` all passed. The only recorded approval is on older commit `1849b09f468b52666de2c3978d8f6709d0d5d5fe`; exact-head independent approval is still required. |
| [#187 — Privacy publication draft](https://github.com/Iamgetty/metadusk-identity/pull/187) | Draft, open, unmerged | `f1f07fbe25174ba80254e6235f1b39195be92bed` | Contains only legal/privacy publication drafts and factsheets. CI run `48833312853` passed; recorded review is dismissed. It remains intentionally untouched and must not be published as approved legal material. |

Open launch issues remain [#182](https://github.com/Iamgetty/metadusk-identity/issues/182) (external assurance and production acceptance) and [#77](https://github.com/Iamgetty/metadusk-identity/issues/77) (architecture/release reconciliation).

## 3. Route and service-boundary trace

### Shared Cloudflare gateway

The deployed `metadusk-identity` Worker is active on its workers.dev hostname and has two distinct VPC service bindings:

- `DII_BACKEND`
- `MTS_BACKEND`

The gateway source and deployed bundle use fixed private backend origins. Paths outside `/mts/` are routed to DII. Paths below `/mts/` are routed to MTS after stripping the `/mts` prefix. There is no cross-service fallback.

The gateway removes hop-by-hop and untrusted forwarded headers, removes DII cookies before sending an MTS request, removes MTS `Set-Cookie` responses, preserves bearer authorization, disables caching, rewrites backend redirects to the public hostname, and exposes separate edge and aggregate readiness behavior. Aggregate `/health/ready` requires both backend readiness endpoints; `/mts/health/ready` is MTS runtime readiness, not permission to execute live verification.

### DII HTTP route families present in source

The DII HTTP server registers routes for:

- liveness and dependency readiness;
- identity registration and current identity;
- session creation, MFA challenge/verification, current-session and session revocation/listing;
- account recovery, password change/reset, email verification and account deletion lifecycle;
- MFA enrollment, confirmation, disablement and recovery;
- application and organisation registries, memberships and service identities;
- authorization catalogue and decisions;
- OAuth 2.0 authorization, consent, token, revocation, introspection and userinfo;
- OIDC discovery, JWKS, authorization/callback and federation resources/revocation;
- the AWS workload OIDC issuer, token and JWKS routes used by the email relay.

### MTS HTTP route families present in source

The MTS server registers:

- liveness, readiness, parser readiness and separate verification readiness;
- product catalogue, product capabilities and product-version reads;
- verification submission by product;
- verification status reads;
- the configured provider callback handling path.

The MTS SDK's `/mts/...` paths align with the shared gateway prefix. The DII SDK currently exposes a smaller convenience surface (identity, applications, organisations and authorization decisions); that is SDK scope, not evidence that the other HTTP routes are absent.

**Route conclusion:** source-level route registration, gateway dispatch and SDK paths are internally consistent. Main CI is green. This does **not** prove that the private AWS backends are reachable or healthy at runtime.

## 4. Cloudflare inventory — all six account Workers

All six Workers were inventoried through their diagrams, settings, deployments and active version metadata. No secret values were retrieved.

| Worker | Active version / traffic | Bindings or role | Finding |
|---|---|---|---|
| `metadusk-identity` | v18, 100%; deployed 2026-12-08 | `DII_BACKEND`, `MTS_BACKEND` VPC services | Shared DII/MTS gateway. Active version annotation records that signing is isolated on the dedicated signer Worker. |
| `metadusk-dii-signer` | v2, 100%; deployed 2026-12-08 | Secret bindings: `MDI_SIGNING_KEYS_JSON`, `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`, `MDI_SIGNER_SHARED_SECRET` | Dedicated Ed25519 signer is configured and active. Secret values were not read. |
| `metadusk-dii-email-relay` | v15, 100%; active since 2026-12-04 | Active v15 has Access client secrets and Resend key, but no `DII_OIDC_ISSUER` binding | **Deployment drift:** v16 was uploaded 2026-12-09 with the shared Metadusk OIDC issuer binding but is not deployed. The active v15 predates that alignment. |
| `persona-inspector` | v3, 100%; deployed 2026-11-28 | `PERSONA_API_KEY` secret | Inventoried only. Persona sandbox completion remains accepted as user-confirmed; no re-integration work was started. |
| `trademate` | v10, 100%; deployed 2026-11-29 | `ASSETS`, `TRADEMATE_API_ORIGIN` | Separate TradeMate frontend Worker; not a DII/MTS launch dependency. |
| `trademate-staging` | v137, 100%; deployed 2026-12-11 | `ASSETS`, `TRADEMATE_API_ORIGIN` | Separate TradeMate staging Worker; post-launch customer work, not a DII/MTS launch dependency. |

Cloudflare returned no observability settings for these Workers in the inspected settings records. Do not assume request logs or traces are available. The current shared Identity entry point is the workers.dev hostname; a production custom domain was not verified in this audit.

### Email relay deployment mismatch

The active email relay is v15. Its active version metadata has no `DII_OIDC_ISSUER` binding. Version 16 is present as an uploaded version and is annotated “Align DII email relay with metadusk-identity main”; it carries `DII_OIDC_ISSUER=https://metadusk-identity.metadusk.workers.dev/aws-email-oidc`, but receives no traffic.

At the time of the 2026-12-12 inventory, the deployed v15 and uploaded v16 relay versions were still test-only, using Resend's test sender and recipient. PR #229 now carries a candidate source correction: explicit `DII_EMAIL_FROM` for the verified Metadusk sender and authenticated payload-digest binding, with no fixed test-recipient allowlist. This candidate is not merged or deployed. The live relay therefore remains **not production-qualified** until the approved source is deployed through release controls and the sender domain, Worker bindings and end-to-end delivery are independently evidenced.

### Signer connection boundary

The dedicated signer Worker is active with the required secret binding names. The shared gateway v18 has only the DII/MTS VPC service bindings; its former signer secret bindings were removed intentionally. DII's remote signer provider expects `IDENTITY_SIGNER_URL`, `IDENTITY_SIGNER_SHARED_SECRET` and `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`. The DII runtime's actual URL and same-secret mapping to the signer's `MDI_SIGNER_SHARED_SECRET` could not be verified because AWS runtime configuration was inaccessible. Do not route DII signing through the shared gateway; the dedicated signer Worker is the configured signer endpoint.

## 5. Runtime and production gates

### AWS access limitation

AWS STS identity lookup succeeded, but the connected role's read-only resource inventory calls were denied by an AWS Organizations service-control policy. EC2, Lambda, ECS, RDS, API Gateway, Secrets Manager and CloudFormation runtime inventory could not be completed.

Consequently this audit does not claim live AWS backend health, current host/container state, VPC tunnel origin health, database readiness, runtime environment correctness, email relay URL correctness, or DII signer URL/secret correctness. No AWS secret values were retrieved.

No successful live HTTP health probe was established for the private DII/MTS backends. Cloudflare bindings and passing CI are not substitutes for runtime health evidence.

### DII

- The `main` snapshot dated 2026-12-12 refused all `NODE_ENV=production` startup. PR #229 adds a narrow, explicit `IDENTITY_RUNTIME_PROFILE=delegated-production` path with strict OIDC, remote metadata, managed signing and distributed rate-limit preflight; it is not merged or deployed. Do not bypass the guard or treat the candidate profile as production authorization.
- The separate first-party `IDENTITY_AUTHORITY=metadusk` profile currently requires PostgreSQL, email delivery, a managed signing-key provider and a distributed account-security rate limiter. It is deferred from the initial delegated-only launch and does not make a database mandatory for DII.
- The live first-party provider configuration and readiness checks were not verified because AWS access was denied.
- Production startup remains blocked pending approved release controls and external acceptance.

### MTS

- MTS remains database-free and transient.
- The production entrypoint forces production policy. Under the current no-persistence release gate, verification execution remains disabled and verification readiness must not be represented as ready.
- Liveness, readiness, parser readiness and catalogue routes are implemented separately from verification readiness.
- Persona sandbox integration is complete, but that does not itself authorize production verification, country/product activation or external evidence processing.

## 6. Current disposition

| Area | Evidence status | Disposition |
|---|---|---|
| DII and MTS route registration | Source and CI verified | Internally consistent; live backend connectivity unverified |
| Shared Cloudflare gateway | Active v18 and both VPC bindings verified | Configuration present; AWS origin health unverified |
| Dedicated DII signer | Active v2 and secret binding names verified | Configured; DII runtime target/secret mapping still unverified |
| DII email relay | 2026-12-12 read-only snapshot: v15 active; v16 uploaded only. PR #229 now updates candidate source; no deployment evidence | Not production-ready until the approved Resend sender/domain and Worker version/bindings are verified |
| DII production startup | Explicit fail-closed guard present | Not launchable in production until approved release gate is resolved |
| MTS catalogue/readiness | Source routes and CI verified | Live backend health unverified |
| MTS verification execution | Production no-persistence guard present | Disabled by design; separate activation decision required |
| Persona sandbox | User-confirmed complete | Closed; do not repeat |
| Smile ID | Out of scope | Not a blocker |
| TradeMate | Post-launch | Not a blocker |
| AWS runtime inventory | Denied by SCP | Unverified; requires authorized read access |
| PR #218 | Exact-head CI green; approval stale | Fresh independent approval required |
| PR #187 | Legal drafts only; CI green; review dismissed | Keep draft until facts and counsel review are complete |

## 7. Required next actions — no automatic deployment

1. Resend is the selected DII transactional-email provider; AWS SES is not a DII dependency. Review PR #229's explicit `DII_EMAIL_FROM` sender configuration and payload-bound assertion changes, verify the Metadusk sender domain in Resend, then deploy the correct Worker version only through the separately approved release process.
2. Obtain authorized AWS read access and verify the exact DII/MTS runtime, VPC service origins, readiness, environment and database/provider state.
3. Verify the DII remote signer module points to `https://metadusk-dii-signer.metadusk.workers.dev`, with matching public-key configuration and shared-secret values, without exposing those values.
4. Verify the DII email relay URL and workload OIDC issuer against the active relay version after its production-safe implementation is approved.
5. Resolve the DII production startup gate only through a reviewed release change after required assurance and operational acceptance.
6. Keep MTS verification execution disabled until its separate provider, country/product, privacy/legal and production acceptance is explicitly approved.
7. Obtain fresh independent approval on PR #218's exact head. Keep PR #187 as a legal-review draft.

No Worker deployment, AWS change, secret read, provider activation, production route activation, PR merge or production data access was performed during this audit.


## 8. Candidate source hardening update — 2026-12-13

PR #229 is the active delegated-production candidate. The following changes are present on its branch but are not merged or deployed:

- Initial DII launch is explicitly delegated and database-free. Metadusk first-party identity authority/account lifecycle and its PostgreSQL-coupled account-security profile remain deferred.
- Resend is the selected DII transactional-email provider. AWS SES is not a DII email dependency.
- The direct Resend adapter was removed from the Identity runtime. First-party email delivery selects `builtin:cloudflare-relay`; the Resend API key exists only as the Cloudflare Worker secret `RESEND_API_KEY`. The DII container is restricted to the private network and reaches the fixed-destination egress sidecar for email and Cloudflare Access certificate retrieval; it has no direct internet egress.
- The Cloudflare Resend relay no longer hardcodes a TradeMate sender or Resend test sender/recipient. It requires a syntactically valid `DII_EMAIL_FROM` value in the exact `Metadusk Identity <address@verified-domain>` format; the actual domain verification remains external evidence.
- DII email-send assertions now include the SHA-256 digest of the exact serialized request body. The Worker recomputes and verifies that digest before forwarding to Resend, preventing recipient or message modification under a valid assertion. The Resend idempotency key remains in place for retries.
- Regression tests cover missing/malformed sender configuration, signed body-digest claims and rejection of modified recipients/message bodies.
- These source changes do not prove the active Cloudflare Worker has been updated, the sender domain is verified, the Resend key is configured, or an end-to-end email has been delivered. The 2026-12-12 Worker inventory is a dated snapshot and must be revalidated through authorized read-only access before any release decision.

No merge, deployment, secret retrieval, provider activation, Worker binding change, DNS change or production-data test was performed for this update.
