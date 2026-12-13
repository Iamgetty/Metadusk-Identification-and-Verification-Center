# DII production network egress requirements

## Current verified boundary

The dedicated DII production VPC is IPv6 dual-stack at the VPC/subnet layer, but the workload security group is deny-by-default and currently permits only outbound TCP and UDP port 7844 to the approved Cloudflare tunnel IPv6 ranges. There is no NAT Gateway, Internet Gateway, or VPC peering route.

This is an intentional minimum tunnel-only baseline. It is not yet sufficient for the delegated-production application to contact its customer-owned dependencies.

## Required outbound dependency classes

The delegated DII runtime may need to initiate connections to:

| Dependency | Protocol | Default destination port | Why |
|---|---|---:|---|
| Cloudflare Tunnel edge | TCP/UDP | 7844 | Connector control and tunnel transport |
| Customer OIDC issuer / token endpoint / JWKS | HTTPS | 443 | Authentication and key discovery |
| Customer metadata/OAuth API | HTTPS | 443 | Durable registry, consent, authorization-code, revocation and OIDC state |
| Managed DII signing Worker | HTTPS | 443 | Ed25519 signing operations |
| Customer Redis/Valkey rate limiter | TLS | Customer-defined, commonly 6380 | Distributed security rate-limit counters only |
| Approved email delivery API, if enabled | HTTPS | 443 | Account security email delivery |
| AWS Systems Manager endpoints | HTTPS | 443 | Instance management and command execution |
| AWS Secrets Manager endpoint | HTTPS | 443 | Retrieve the DII tunnel credential |
| Approved image registry | HTTPS | 443 | Retrieve immutable application and connector images |

Do not add broad `0.0.0.0/0`, `::/0`, or unrestricted internet egress to solve these requirements.

## Required qualification inputs

Before the production security group is expanded, the DII deployment owner must have:

1. Exact canonical URLs and ports for the customer OIDC issuer, metadata API, signing Worker and rate-limit service.
2. Resolved IPv6 destination ranges or an approved private endpoint for each dependency. If a provider has no stable IPv6 destination, define a reviewed egress proxy or private connectivity pattern instead of silently enabling IPv4 internet access.
3. A tenant-specific endpoint allowlist and documented ownership/rotation process.
4. A defined AWS management path: pre-baked immutable AMI and image artifacts, or explicitly approved VPC endpoints / other egress. SSM and Secrets Manager are not reachable from the current tunnel-only security group.
5. A defined image-delivery path that works before the application starts. The new VPC currently cannot pull from a public registry.
6. Tests proving that each allowed endpoint is reachable and every non-allowlisted endpoint is blocked.

## Implementation guardrails

- Keep Cloudflare tunnel transport on its own TCP/UDP 7844 allowlist.
- Prefer VPC interface endpoints for AWS control-plane APIs when their recurring costs are approved; attach endpoint security groups only to the DII runtime security group and required service ports.
- Prefer immutable images preloaded through a reviewed AMI or a narrowly scoped private registry path.
- Never use customer provider credentials in security-group descriptions, user data, command arguments or logs.
- Do not share DII egress permissions with MTS or TradeMate.
- Keep MTS in its own VPC and keep TradeMate RDS connectivity isolated from DII.
- Re-run the live VPC foundation verifier after any approved egress change and extend it to assert the exact approved CIDR/port set.

## Current release gate

No DII production host or application is deployed. The current Cloudflare-only egress rules are insufficient for the provider calls and AWS management/image retrieval listed above. The application deployment remains blocked until exact provider endpoints and an approved bootstrap/egress path are defined. No AWS routes, security groups, VPC endpoints or recurring services were changed while documenting this requirement.
