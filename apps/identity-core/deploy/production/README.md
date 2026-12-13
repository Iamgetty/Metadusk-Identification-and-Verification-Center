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
