# DII production VPC foundation verification

Run this read-only verifier before attaching any workload to the dedicated DII production VPC.

```sh
python3 -m pip install boto3
python3 apps/identity-core/deploy/production/verify-dii-vpc-foundation.py \
  --config apps/identity-core/deploy/production/dii-vpc-foundation-2026-12-13.json
```

The operator must use an AWS identity authorized for EC2 `Describe*` calls in the configured region. The script does not need or read Secrets Manager, SSM parameter values, identity data, or instance user data.

It checks:
- VPC IPv4/IPv6 address space and available state;
- exactly two private subnets in the configured distinct Availability Zones;
- subnet public IPv4 auto-assignment disabled;
- explicit per-subnet route tables with local routes and IPv6 egress-only routing;
- absence of IPv4 default, Internet Gateway, NAT Gateway and VPC peering routes;
- DII security group ingress deny-by-default and exact Cloudflare IPv6 TCP/UDP port 7844 egress allowlist.

A PASS is only evidence that the network foundation matches this configuration at the time of the check. It does not qualify an application, provider, tunnel connector, IAM role, Cloudflare VPC Service, or production release. It does not authorize infrastructure changes or production traffic.


# DII delegated-production runtime preparation

This deployment definition is for the separate DII production VPC only. It is deliberately database-free and does not include MTS, TradeMate, PostgreSQL, Mailpit, or a public host port.

## Files

- `../docker-compose.delegated-production.yml`: isolated identity API and DII-only Cloudflare connector.
- `identity.env.example`: application provider configuration template (customer-owned providers; no DII database).
- `compose.env.example`: non-secret immutable image reference file.
- `../ssm/Metadusk-DII-Install-Production-Tunnel-Token-Document.json`: fixed SSM document to install the existing DII tunnel token from the single Secrets Manager secret.

## Network contract

- DII API and cloudflared use the dedicated host's network namespace. The API binds only to `127.0.0.1:8788`; it is not exposed on the EC2 network interface.
- The connector publishes no listener ports and forwards to the loopback API origin `http://127.0.0.1:8788`.
- This host-network arrangement gives the DII process the host's IPv6 egress path; the EC2 security group remains the network egress enforcement boundary. The current allowlist is still tunnel-only and must be expanded only with approved provider destination ranges.
- Configure the dedicated Cloudflare tunnel's service origin to `http://127.0.0.1:8788` on tunnel `47b5d02d-9106-4357-b6d2-5978cc84a4bb`. This is a configuration target only; no Cloudflare tunnel, Worker, DNS or route was changed by adding these files.
- The connector image is pinned to the exact digest observed on the existing connector host, not a mutable `latest` tag. The pinned image was run offline on the existing host and reported cloudflared 2026.12.0, which supports `--token-file`.
- The DII EC2 security group remains deny-by-default ingress with only the approved Cloudflare IPv6 TCP/UDP 7844 egress rules.

## Runtime contract

The identity service is forced to:
- `NODE_ENV=production`;
- `IDENTITY_RUNTIME_PROFILE=delegated-production`;
- `IDENTITY_AUTHORITY=customer`;
- `IDENTITY_PERSISTENCE=memory`;
- `IDENTITY_AUTO_MIGRATE=false`;
- `IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true`.

The customer identity provider owns credentials, MFA/recovery and sessions. The customer metadata API owns durable registry/OAuth/OIDC state. The remote signer owns signing operations. The distributed rate limiter is only for rate-limit counters. No database URL is permitted. Provider secrets belong in the root-protected runtime environment file, never in this repository or image.

The application has no published Docker port. Cloudflare is the only intended ingress path. The connector starts only after the API passes its readiness health check.

## Prepare on a provisioned host

1. Install Docker Engine and the Compose plugin from an approved, preloaded AMI or artifact source. The instance must be dedicated to DII.
2. Ensure the immutable DII application image and pinned cloudflared image are already present locally. Do not rely on a public pull path: the current VPC has no NAT/Internet Gateway and its security group permits only Cloudflare tunnel egress.
3. Install `/etc/metadusk-dii/compose.env` and `/etc/metadusk-dii/identity.env` with root ownership and mode `0600`. The latter must be populated from the delegated-production template using qualified customer endpoints and protected secrets.
4. The fixed SSM document is prepared, but cannot currently run: the DII VPC has no Systems Manager or Secrets Manager VPC endpoints and no general egress route. Execute it only after an approved private management/secret-retrieval path is available. It reads only `metadusk/dii/production/cloudflare-tunnel-token`, whose read permission is already scoped in the DII runtime role, and writes the token as root-only mode `0400` without printing it.
5. Verify the Cloudflare tunnel connector is healthy and attached to the dedicated tunnel. Configure the VPC Service target as described above only after the host and provider qualification are approved.
6. Run `docker compose --env-file /etc/metadusk-dii/compose.env -f docker-compose.delegated-production.yml config --quiet`, then inspect the rendered configuration locally to confirm no secret values are logged or exposed.
7. Start the stack only after a separate production deployment approval. Verify local `/health/ready`, then the private Cloudflare VPC Service path, then the Worker path. Do not change customer DNS until all provider, restart, multi-instance, tenant-isolation and fail-closed tests pass.

## Current provisioning limitation

The DII VPC foundation intentionally has no NAT Gateway or Internet Gateway. It also has no SSM, Secrets Manager, or image-registry VPC endpoints. A new host therefore cannot currently be bootstrapped through SSM or pull images from a registry without an additional network path or pre-baked image. Interface endpoints, NAT, or other paid infrastructure require explicit cost approval. This deployment preparation does not provision a host, endpoint, image registry, or any recurring service.

## Rollback

Before production traffic is enabled, rollback means stopping only the new DII stack and leaving the existing shared host, MTS production VPC, TradeMate peering and old tunnel untouched. Do not delete the old DII database or host until an independent backup exists and all dependencies are verified off the shared VPC.



## Read-only preflight

Before starting any container, run:

```sh
sudo bash apps/identity-core/deploy/production/preflight-dii-delegated-production.sh
```

The preflight verifies root-only runtime files, local availability of both immutable images, the delegated-only provider profile, absence of DII database connection variables, and Compose syntax. It does not start, stop, restart, or modify containers.

The Compose file requires `DII_IMAGE` to be an immutable SHA-256 image reference. The example deliberately contains an invalid placeholder until a reviewed release artifact exists. Do not substitute a mutable tag.


## Provider endpoint IPv6 qualification

After real staging provider URLs are approved, run the read-only endpoint qualification from an operator workstation with Node.js 24:

```sh
cd apps/identity-core
# Replace these example hostnames with the actual approved provider endpoints.
NODE_ENV=staging \
IDENTITY_OIDC_ISSUER=https://login.customer.example \
IDENTITY_CUSTOMER_METADATA_API_URL=https://metadata.customer.example \
IDENTITY_SIGNER_URL=https://signer.metadusk.example \
IDENTITY_RATE_LIMIT_REDIS_URL=rediss://redis.customer.example:6380 \
npm run qualify:provider-egress
```

The command fetches the OIDC discovery document over a pinned IPv6 address, checks issuer equality, resolves every advertised OIDC endpoint plus metadata, signer and Redis hosts to public IPv6, and emits candidate TCP /128 security-group rules. It refuses IPv4-only, private, link-local, multicast and documentation addresses. It performs no AWS or Cloudflare mutations and does not print provider credentials. The output is a point-in-time proposal only; provider IP stability and egress ownership must be reviewed before any rule is approved.

This qualification is required because the existing DII egress-only Internet Gateway provides the IPv6 path, but the current DII security group allows only Cloudflare tunnel transport. No provider egress rules have been added.
