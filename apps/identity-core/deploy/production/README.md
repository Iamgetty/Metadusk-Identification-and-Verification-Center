# DII production VPC foundation verification

## Live host status (2026-12-13)

- Instance `i-0886162025ac685f4` is running as `t3.small` in the dedicated DII VPC, private IPv4 `10.82.7.98`, with one IPv6 address and no public IPv4.
- It was launched from launch template `lt-0af2760b000968cab` version `2`. EC2 system and instance status checks are `ok`; SSM is online.
- The committed bootstrap completed successfully: Docker is active, Docker Compose is `v2.40.3`, the Docker API has no TCP listener, and there are no application containers.
- The official Cloudflare `cloudflared` RPM `2026.12.0-1` is installed. The pinned `cloudflare/cloudflared` image from the Compose definition is pulled and digest-verified locally.
- IPv6 DNS resolution and TCP connectivity to `region1.v2.argotunnel.com:7844` succeeded.
- The dedicated Cloudflare tunnel currently has no connector connections and its remote configuration is empty. No tunnel, Worker, DNS, or customer route has been changed. The tunnel token is not yet installed on the host.
- A read-only SSM host check confirmed `/etc/metadusk-dii/secrets/cloudflare-tunnel-token` is absent and the DII connector systemd unit is not installed. The registered token-install SSM document is active, but has not completed an execution.
- The identity API has not been deployed. The deployment template is being aligned with the already-reviewed TradeMate customer-owned PostgreSQL authentication, metadata and rate-limiter adapters; it must not select generic OIDC/remote-HTTP/Redis providers for TradeMate. The DII runtime remains memory-only and must not receive a DII database URL. The TradeMate database endpoint, CA, migration state, restricted roles and network path must be qualified from approved non-secret evidence before any provider activation. Do not start the Compose stack until PR #229 integration, exact provider configuration, restart/multi-instance behavior, tenant isolation and fail-closed checks are accepted.


Run these read-only verifiers before attaching any workload to the dedicated DII production VPC.

```sh
python3 -m pip install boto3
python3 apps/identity-core/deploy/production/verify-dii-vpc-foundation.py \
  --config apps/identity-core/deploy/production/dii-vpc-foundation-2026-12-13.json
python3 apps/identity-core/deploy/production/verify-dii-runtime-launch-template.py \
  --config apps/identity-core/deploy/production/dii-runtime-launch-template-2026-12-13.json
```

The operator must use an AWS identity authorized for EC2 `Describe*` calls in the configured region. The scripts use EC2 Describe APIs only. They do not need or read Secrets Manager, SSM parameter values, identity data, or instance user data. The launch-template verifier confirms the recorded launch template configuration.

It checks:
- VPC IPv4/IPv6 address space and available state;
- the two configured private subnets in distinct Availability Zones, plus the explicitly declared temporary NAT public subnet;
- subnet public IPv4 auto-assignment disabled;
- explicit private route tables with local routes, IPv6 egress-only routing, and the temporary IPv4 default route through the declared NAT Gateway;
- absence of direct Internet Gateway and peering routes from private subnets; exact temporary NAT routing; and a public-subnet-only Internet Gateway route;
- DII security group ingress deny-by-default and exact Cloudflare IPv6 TCP/UDP port 7844 egress allowlist; temporary separate SG with no ingress and HTTPS-only IPv4 egress.

A PASS is only evidence that the network foundation matches this configuration at the time of the check. It does not qualify an application, provider, tunnel connector, IAM role, Cloudflare VPC Service, or production release. It does not authorize infrastructure changes or production traffic.


# DII delegated-production runtime preparation

This deployment definition is for the separate DII production VPC only. It has no DII-owned database service or DII database URL. It connects only to the customer-owned TradeMate PostgreSQL authority through the reviewed customer adapters; it does not include MTS, a DII PostgreSQL service, Mailpit, or a public host port.

## Files

- `../docker-compose.delegated-production.yml`: isolated identity API and DII-only Cloudflare connector.
- `identity.env.example`: TradeMate-specific customer provider configuration template (TradeMate-owned PostgreSQL adapters; no DII database).
- `compose.env.example`: non-secret immutable image reference file.
- `../ssm/Metadusk-DII-Install-Production-Tunnel-Token-Document.json`: fixed SSM document to install the existing DII tunnel token from the single Secrets Manager secret.
- `bootstrap-dii-host.sh`: idempotent Amazon Linux 2023 bootstrap for Docker, pinned Docker Compose and SSM Agent; it does not retrieve secrets or start application containers.
- `dii-runtime-launch-template-2026-12-13.json`: expected settings for the prepared, private DII launch template.

## Network contract

- DII API and cloudflared use the dedicated host's network namespace. The API binds only to `127.0.0.1:8788`; it is not exposed on the EC2 network interface.
- The connector publishes no listener ports and forwards to the loopback API origin `http://127.0.0.1:8788`.
- This host-network arrangement gives the DII process both IPv6 and temporary IPv4 egress paths; EC2 security groups remain the enforcement boundary. Keep the base DII SG tunnel-only. Attach the separate temporary NAT SG only to the DII runtime host while the IPv4 bridge is active; it allows outbound TCP 443 only and has no ingress.
- Configure the dedicated Cloudflare tunnel's service origin to `http://127.0.0.1:8788` on tunnel `47b5d02d-9106-4357-b6d2-5978cc84a4bb`. This is a configuration target only; no Cloudflare tunnel, Worker, DNS or route was changed by adding these files.
- The connector image is pinned to the exact digest observed on the existing connector host, not a mutable `latest` tag. The pinned image was run offline on the existing host and reported cloudflared 2026.12.0, which supports `--token-file`.
- The base DII EC2 security group remains deny-by-default ingress with only approved Cloudflare IPv6 TCP/UDP 7844 egress. A separate temporary SG (`sg-0db0b299a5e447d64`) allows only outbound TCP 443 to IPv4 through the NAT Gateway; it has no ingress and is attached only to the DII runtime host as a temporary bootstrap bridge.

## Runtime contract

The identity service is forced to:
- `NODE_ENV=production`;
- `IDENTITY_RUNTIME_PROFILE=delegated-production`;
- `IDENTITY_AUTHORITY=customer`;
- `IDENTITY_PERSISTENCE=memory`;
- `IDENTITY_AUTO_MIGRATE=false`;
- `IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true`.

TradeMate owns credentials, MFA/recovery, sessions, durable metadata/OAuth state and distributed rate-limit counters in its existing PostgreSQL database. DII uses the reviewed TradeMate authentication, metadata and rate-limiter adapters; the latter open bounded customer-owned pools with TLS verify-full. DII itself remains memory-only and has no DII database URL. The remote signer owns signing operations. Provider secrets belong in the root-protected runtime environment file, never in this repository or image.

The application has no published Docker port. Cloudflare is the only intended ingress path. The connector starts only after the API passes its readiness health check.

## Prepare on a provisioned host

1. The approved host is already launched from launch template `lt-0af2760b000968cab` version `2`: Amazon Linux 2023 x86_64, `t3.small`, private subnet, no public IPv4, one IPv6 address, dedicated DII instance profile, IMDSv2 required, encrypted 30 GiB gp3 root volume.
2. The committed bootstrap has already run successfully through SSM. It verified account identity, installed/started SSM Agent and Docker, installed Docker Compose v2.40.3 after SHA-256 verification, configured bounded Docker logs, and did not start application containers or retrieve secrets. The host must be dedicated to DII.
3. Ensure the immutable DII application image and pinned cloudflared image are available from the approved registry over the temporary HTTPS NAT path. Attach both the base DII SG and the separate temporary NAT SG to the DII host; do not attach the temporary SG to MTS or TradeMate.
4. Install `/etc/metadusk-dii/compose.env` and `/etc/metadusk-dii/identity.env` with root ownership and mode `0600`. The latter must be populated from the delegated-production template using qualified customer endpoints and protected secrets.
5. The fixed SSM document `Metadusk-DII-Install-Production-Tunnel-Token` is registered in `eu-north-1`; its execution is still pending because the secret-install action has not completed. It reads only `metadusk/dii/production/cloudflare-tunnel-token`, whose read permission is scoped in the DII runtime role, and writes the token as root-only mode `0400` without printing it.
6. The host's IPv6 path to Cloudflare Tunnel edge TCP 7844 has been verified. The Cloudflare tunnel `metadusk-dii-production-vpc` currently has no connections and an empty remote configuration. Install the token, then configure the DII-only origin/VPC Service after the application is ready; no production Cloudflare configuration has been changed.
7. Run `docker compose --env-file /etc/metadusk-dii/compose.env -f docker-compose.delegated-production.yml config --quiet`, then inspect the rendered configuration locally to confirm no secret values are logged or exposed.
8. Start the stack only after a separate production deployment approval. Verify local `/health/ready`, then the private Cloudflare VPC Service path, then the Worker path. Do not change customer DNS until all provider, restart, multi-instance, tenant-isolation and fail-closed tests pass.

## Current provisioning limitation

A temporary public NAT Gateway is provisioned in a dedicated public subnet in eu-north-1a. Both DII private subnets have IPv4 default routes through this NAT; neither private subnet has a direct Internet Gateway route or public IPv4 auto-assignment. The NAT public subnet has no automatic public-IP assignment; only the NAT Gateway owns its allocated Elastic IP. A separate no-ingress security group permits outbound TCP 443 only and is intended for the DII runtime host during bootstrap/provider qualification. This NAT is temporary and incurs hourly and per-GB processing charges. The temporary SG currently permits TCP 443 only; the TradeMate PostgreSQL endpoint (normally TCP 5432) is not reachable through this bridge. Do not expose the database publicly or open a broad database egress rule. A private route and narrowly scoped security-group path must be separately reviewed and approved before customer DB qualification. Remove the NAT after provider, management and image paths are qualified over IPv6; do not allow it to become the permanent architecture.

## Rollback

Before production traffic is enabled, rollback means stopping only the new DII stack and leaving the existing shared host, MTS production VPC, TradeMate peering and old tunnel untouched. Do not delete the old DII database or host until an independent backup exists and all dependencies are verified off the shared VPC.



## Read-only preflight

Before starting any container, run:

```sh
sudo bash apps/identity-core/deploy/production/preflight-dii-delegated-production.sh
```

The preflight verifies root-only runtime files and customer CA mount, local availability of both immutable images, the delegated-only TradeMate adapter profile, TLS verify-full, key formats, absence of DII-owned database variables and Compose syntax. It does not start, stop, restart, or modify containers.

The Compose file requires `DII_IMAGE` to be an immutable SHA-256 image reference. The example deliberately contains an invalid placeholder until a reviewed release artifact exists. Do not substitute a mutable tag.


## TradeMate PostgreSQL and signer egress qualification

After the actual customer-owned TradeMate database endpoint and signer URL are approved, run the read-only qualifier from an operator workstation with Node.js 24. Supply the database URL through the approved secret manager/environment injection; do not paste credentials into chat, source control or CI:

```sh
cd apps/identity-core
NODE_ENV=staging \
TRADEMATE_IDENTITY_DATABASE_URL="$TRADEMATE_IDENTITY_DATABASE_URL" \
TRADEMATE_IDENTITY_PGSSLMODE=verify-full \
TRADEMATE_IDENTITY_PGSSLROOTCERT=/secure/path/trademate-postgres-ca.pem \
IDENTITY_SIGNER_URL=https://signer.metadusk.example \
npm run qualify:provider-egress
```

In TradeMate mode the command resolves only the customer PostgreSQL hostname and remote signer, requires TLS `verify-full`, and emits candidate TCP rules for the resolved IPv6 addresses and actual ports. It does not print the database URL, username, password or key material. It refuses IPv4-only, private, link-local, multicast and documentation addresses. It performs no AWS or Cloudflare mutations. The output is a point-in-time proposal only. The former non-secret URL placeholder in the PR history has one exact Gitleaks fingerprint allowlisted; the current environment template contains no embedded database credentials.

**Current network gate:** the dedicated DII VPC has no approved private route to the TradeMate RDS network. A private RDS endpoint will not pass this public-IPv6 qualifier, and must not be made public to satisfy it. The customer database adapter cannot be production-qualified until a separately approved private connectivity design and least-privilege database security-group path exist. No peering, route, security-group or database setting is changed by this work.

The base DII security group remains Cloudflare-only. The temporary NAT security group remains HTTPS-only and is not a PostgreSQL path.
