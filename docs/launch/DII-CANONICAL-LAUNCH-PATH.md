# DII canonical launch and audit path

**Status:** Updated through PR #628 (`d411787c3699f07b040fec4ec3eced96a220074f`) on 2026-12-30. PR #628 adds and qualifies the canonical first-party standalone production Compose manifest and makes the protected publisher validate that manifest. Main-branch Verification Platform CI run #52758233417 completed successfully. This is source/CI evidence only: no production image has been published from this SHA, no Worker has been deployed from the latest source, and no production host rollout has occurred. This file is the single entry point for an auditor tracing DII from public ingress to durable state and the independent MAS integration. It supersedes earlier first-party PostgreSQL and process-memory standalone deployment instructions.

## 1. Product and authority boundaries

- **DII** is the identity authority and owns identity lifecycle, proofing references, organisation relationships, application/service metadata, authorization policy and privacy/audit state.
- **MAS** is an independent public product. MAS owns credentials, authenticators, MFA/recovery, authentication sessions, access/refresh-token issuance, signing keys and JWKS. DII must consume MAS-authenticated principals; DII must not recreate MAS credential/session ownership.
- **DII is database-free.** The first-party standalone runtime uses the existing dedicated DII State Authority as its explicit durable state plane. It must fail closed; it has no PostgreSQL, process-memory, MIS or hidden-store fallback.
- The four customer installation options are **Standalone**, **Customer Database**, **Metadusk MIS**, and **Delegated Customer Identity**. The first-party State Authority is an internal implementation of the Standalone first-party runtime, not a fifth customer option. MIS remains unavailable until implemented and qualified.
- **Customer-Hosted DII** is a hosting-location choice, separate from the four installation modes; it does not replace Delegated Customer Identity. Both Metadusk-hosted and customer-hosted deployment must be orchestrated by the DII Installation Manager using existing DII components. See [DII Installation Manager](../installation/DII-INSTALLATION-MANAGER.md). DII remains the identity provider; an external IdP is not a prerequisite.

## 2. Canonical connection graph

### Public DII API

```text
Client / DII SDK
  -> [https://metadusk-dii-edge.metadusk.workers.dev](https://metadusk-dii-edge.metadusk.workers.dev)  (temporary public endpoint)
  -> metadusk-dii-edge Worker
  -> DII-only VPC Service binding (DII_BACKEND)
  -> DII API on the existing DII host :8788
```

The Worker source of record is [`apps/identity-core/cloudflare/dii-edge-worker.mjs`](../../apps/identity-core/cloudflare/dii-edge-worker.mjs). The Workers.dev hostname is temporary; the future DII custom domain must be a configuration/route change, not a second identity architecture. Do not use a TradeMate hostname or the shared `metadusk-identity` Worker as the DII entry point.

### DII durable state and signing

```text
DII API
  -> IDENTITY_DII_STATE_AUTHORITY_URL
  -> DII edge internal route: /internal/dii-state-authority/*
  -> metadusk-dii-edge service binding
  -> metadusk-dii-state-authority Worker
  -> Durable Object tenant boundary
       |-> metadusk-dii-signer Worker -> AWS KMS signing API (Ed25519)
       |-> independent AWS audit-witness API (checkpoint advance / health)
```

The signer and audit witness are separate outbound dependencies: the signer supplies cryptographic signatures, while the State Authority Worker calls the independent witness API directly for checkpoint advancement and health. Do not model the witness as downstream of the signer.

The Node client must load its State Authority token from the protected `IDENTITY_DII_STATE_AUTHORITY_TOKEN_FILE`; production must not use an environment-injected token. The endpoint and token loader are implemented in [`dii-state-authority-credentials.mjs`](../../apps/identity-core/src/dii-state-authority-credentials.mjs) and [`load-dii-state-authority-ssm-config.mjs`](../../apps/identity-core/scripts/load-dii-state-authority-ssm-config.mjs).

### MAS private integration

```text
MAS service
  -> authenticated private registration channel :8790 (mTLS)
  -> DII MAS registration runtime
  -> DII State Authority

MAS service
  -> authenticated private authorization channel :8791 (mTLS)
  -> DII MAS authorization runtime
  -> DII authorization policy / State Authority
```

These are private service listeners, not browser/public API routes. The current Workers.dev public edge is **not** a MAS mTLS transport. PR #615 first blocked the three exact MAS endpoints; PR #623 reserved the entire normalized `/v1/mas` namespace; PR #626 added bounded repeated decoding and rejection of nested encoded aliases so downstream decoding cannot reinterpret a public path as a private MAS route. These changes are merged in source, but the production Worker has not thereby been deployed. A real MAS-to-DII private authenticated route, peer certificate trust, MAS peer identity mapping and approved signing-key verification remain required. Never forward unverified client-certificate headers or expose ports 8790/8791 publicly.

## 3. Code and release source of truth

| Concern | Canonical source |
|---|---|
| Runtime entrypoint and profile selection | [`apps/identity-core/src/index.mjs`](../../apps/identity-core/src/index.mjs) |
| Approved first-party profile | `IDENTITY_RUNTIME_PROFILE=first-party-standalone`, `IDENTITY_PERSISTENCE=state-authority` |
| First-party composition | [`dii-first-party-standalone-runtime.mjs`](../../apps/identity-core/src/dii-first-party-standalone-runtime.mjs) |
| Durable provider composition | [`dii-first-party-state-authority-runtime.mjs`](../../apps/identity-core/src/dii-first-party-state-authority-runtime.mjs) |
| State Authority client/contract | [`dii-identity-state-authority-client.mjs`](../../apps/identity-core/src/dii-identity-state-authority-client.mjs), [`dii-identity-state-authority-contract.mjs`](../../apps/identity-core/src/dii-identity-state-authority-contract.mjs) |
| Edge Worker | [`dii-edge-worker.mjs`](../../apps/identity-core/cloudflare/dii-edge-worker.mjs) |
| State Authority Worker | [`dii-state-authority-worker.mjs`](../../apps/identity-core/cloudflare/dii-state-authority-worker.mjs) |
| Signer Worker | [`dii-signing-worker.mjs`](../../apps/identity-core/cloudflare/dii-signing-worker.mjs) |
| AWS witness | [`apps/identity-core/aws/dii-audit-witness/`](../../apps/identity-core/aws/dii-audit-witness/) |
| MAS integration contract/runtime | [`apps/identity-core/src/dii-mas/`](../../apps/identity-core/src/dii-mas/), registration and authorization runtime modules in the same `src/` directory |
| Production image build | [`apps/identity-core/deploy/Dockerfile.production`](../../apps/identity-core/deploy/Dockerfile.production) |
| Protected image publisher | [`.github/workflows/dii-production-image-publisher.yml`](../../.github/workflows/dii-production-image-publisher.yml) |
| Runtime preflight | [`apps/identity-core/scripts/self-hosted-preflight.mjs`](../../apps/identity-core/scripts/self-hosted-preflight.mjs) |
| State Authority host config bootstrap | [`apps/identity-core/scripts/load-dii-state-authority-ssm-config.mjs`](../../apps/identity-core/scripts/load-dii-state-authority-ssm-config.mjs) |

The first-party production Compose manifest is `apps/identity-core/deploy/docker-compose.first-party-production.yml` (merged in PR #628). It selects `IDENTITY_RUNTIME_PROFILE=first-party-standalone` and `IDENTITY_PERSISTENCE=state-authority`, mounts the protected State Authority token file and trusted provider directory read-only, and binds API/MAS host ports to private host addresses. The publisher's qualification job validates this exact manifest. This does not provision the host config, trust modules, peer certificates, firewall permissions, or running containers. The first-party runtime starts the DII API on 8788 and the MAS registration/authorization listeners on 8790/8791 only after provider composition and readiness checks succeed. The exact listener bind addresses and trust modules must come from approved operator configuration; do not invent them.

## 4. What is connected versus what is not

**Source-controlled:** the first-party State Authority runtime composition, protected State Authority token-file loader, dedicated edge/State Authority/signer Worker sources, MAS registration and authorization runtime seams, fail-closed preflight, production image build, and public-edge route rejection.

**Signer deployment drift (read-only Cloudflare inventory, 2026-12-30):** the live `metadusk-dii-signer` still has the legacy `DII_NATIVE_SIGNER` service binding to `metadusk-dii-signer-canary`; its live version predates the reviewed KMS-proxy configuration and does not yet establish the KMS-backed signing path. The canary remains deployed but is not approved as a fallback. The reviewed Wrangler source now disables the signer's public `workers.dev` endpoint, enables redirect rejection compatibility, and uses only the AWS KMS API. The read-only secret-name inventory confirms the State Authority caller secret `DII_SIGNER_SHARED_SECRET` and signer inbound names `DII_STATE_AUTHORITY_SHARED_SECRET` / `MDI_SIGNER_SHARED_SECRET`, but secret-value equality has not been verified. Legacy native signer and JWK secret bindings remain configured and must not be deleted until the KMS route is deployed and independently verified. This is a source correction only; do not change the live Worker until a separately authorized deployment and post-deploy verification.

**Previously observed deployed wiring (read-only inventory):** dedicated DII edge, State Authority and signer Workers; DII edge service bindings; State Authority Durable Object namespace and signer/witness bindings; existing DII host and SSM parameter family. These observations do not prove end-to-end readiness and must be rechecked before release.

**Not established by source or CI alone:** current live Worker version matching the merged source, a running first-party container, canonical host service/Compose wiring for the approved profile, live token-to-Worker authentication, a working MAS private channel, real MAS peer identity/certificate custody, witness checkpoint advancement/restore, or end-to-end identity lifecycle/revocation. Do not label any of these complete without fresh evidence.

The old PostgreSQL first-party deployment helper/Compose files were removed because they selected the wrong runtime profile. The generic production Compose file is not a substitute: it is not the first-party standalone deployment manifest. The source-controlled first-party host manifest is `apps/identity-core/deploy/docker-compose.first-party-production.yml`; the protected publisher now validates this profile rather than the delegated Compose file. The manifest pins the first-party State Authority profile, mounts protected token/provider directories, and keeps the MAS listeners on the private host address. It does not create MAS trust modules, certificates, peer mappings or firewall permissions: those remain operator-provisioned, and startup stays fail-closed until they exist.

## 4A. Live Cloudflare deployment snapshot (read-only, 2026-12-30)

The following is deployed-version evidence from Cloudflare's Workers API, not source intent:

| Worker | Live version | Deployment date | Live connection / status |
|---|---|---|---|
| `metadusk-dii-edge` | `29d0d217-c5c2-43a7-868c-c3640b004e01` | 2026-12-26 | Public Workers.dev endpoint enabled; DII_BACKEND VPC service and DII_STATE_AUTHORITY binding present. |
| `metadusk-dii-state-authority` | `cbbe542e-21c0-4694-9992-ebf89666c8d2` | 2026-12-26 | Workers.dev disabled; incoming edge binding, tenant Durable Object, outgoing signer binding present. |
| `metadusk-dii-signer` | `9f95c515-9b01-47e0-b00a-a27a209e65ea` | 2026-12-26 | Workers.dev still enabled; incoming State Authority binding; outgoing `DII_NATIVE_SIGNER` binding to canary still active. |
| `metadusk-dii-signer-canary` | `496c7098-f967-4a78-88d0-108c0ae595a2` | 2026-12-21 | Still receives the signer's native-signer service binding; not unused and must not be deleted yet. |

**Important deployment/source distinction:** PR #623 and PR #626's public `/v1/mas` namespace protections are merged in source but are not represented by the currently deployed edge version above. PR #618's KMS-only signer and private Worker config are merged in source but are not represented by the currently deployed signer version above. Do not claim either production correction is live until the exact Worker is deployed and its new version/bindings are re-read. The signer cutover is still blocked on a verified non-disclosing secret-value match, KMS public-key set verification, explicit Worker deployment authorization and post-deploy signing qualification.

The diagrams returned by Cloudflare are configuration inventory, not observed request traffic or proof of successful end-to-end calls. The live snapshot is bounded to the discovered Worker relationships; it does not establish backend listener health, current container revision, or MAS private-channel readiness.

## 5. Launch sequence

1. **Source and CI qualification — complete:** PR #628 merged the first-party standalone Compose manifest; main CI run #52758233417 passed.
2. **Publish immutable image — pending operator dispatch:** the protected publisher workflow qualifies source, builds/pushes the image to `metadusk/dii-production`, enforces the ECR critical/high scan gate, and records SBOM and build-provenance attestations. It does **not** deploy the image to EC2 or deploy Cloudflare Workers. It requires `workflow_dispatch` on `main`, a release ID, the exact `PUBLISH-DII-PRODUCTION-IMAGE` input, and the `dii-production-release` GitHub environment approval. Available GitHub integration actions do not expose workflow dispatch; do not bypass this gate with a manual build or push.
3. **Host installation — pending:** install the published immutable digest using the merged first-party Compose manifest, but only after approved host configuration and operator trust-provider files exist. The canonical host directory `/etc/metadusk-dii` and production `identity.env` were absent in the last read-only host inspection; recheck before installation.
4. **MAS private trust — pending:** establish the private MAS-to-DII channel with real client certificate/CA custody, peer identity mapping, DII server trust and Ed25519 signature verification. The current Workers.dev public hostname cannot provide this mTLS path. Do not expose ports 8790/8791 or fabricate trust identities.
5. **End-to-end qualification — pending:** run preflight, State Authority durability/witness qualification, MAS registration/authorization tests and the full lifecycle/revocation smoke against the exact published image and real providers.
6. **Separate deployment approvals:** deploy the image to EC2 and deploy Cloudflare Workers only under the applicable production authorization, then verify the live Worker versions, bindings, health and traffic. Custom-domain traffic cutover remains a separate future change. Keep MTS and TradeMate unchanged.

## 6. Explicitly out of scope for this cleanup

No production container, host file, AWS resource, Cloudflare Worker, Durable Object namespace, secret, key, IAM policy, VPC service, DNS record, custom domain, route, traffic, MAS deployment, MTS resource or TradeMate resource is changed by repository cleanup. Historical release/qualification records remain available as evidence; they are not executable deployment instructions.
