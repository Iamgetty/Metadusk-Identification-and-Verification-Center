# TradeMate customer authority — DII production deployment

This profile deploys DII in its own VPC and uses TradeMate as the first real delegated-identity customer. It does not use the retired shared VPC and does not change the separate MTS VPC.

## Runtime ownership

- DII owns its API, OIDC endpoints, signing orchestration, provider adapters, rate-limit orchestration and audit integration.
- TradeMate remains the identity authority for the `trademate-staging` tenant: TradeMate owns passwords, email verification, MFA/TOTP, recovery and account lifecycle.
- TradeMate's PostgreSQL database remains TradeMate-owned. DII connects through the private DII-to-TradeMate route and verified PostgreSQL TLS; DII does not run migrations.
- DII's own persistence profile remains `memory`; durable customer account/security/metadata/rate-limit state is handled by the TradeMate adapters and TradeMate database.
- DII identity JWTs are signed by the dedicated production Ed25519 KMS key pair. The AWS workload OIDC assertion is signed by a separate P-384 KMS key through the DII host-only egress proxy. The identity container has IMDS disabled.
- AWS KMS and STS calls use dual-stack endpoints. The DII VPC has no NAT gateway.

## Required host files

- `/etc/metadusk-dii/identity.env`: non-secret runtime configuration, root:root, mode 0600.
- `/etc/metadusk-dii/trademate-customer.env`: restricted customer database and account-security secrets, root:root, mode 0600; populate with `node deploy/staging/install-trademate-customer-env.mjs`.
- `/etc/metadusk-dii/certs/rds-global-bundle.pem`: verified RDS CA bundle, read-only.
- `/etc/metadusk-dii/image.env` or Compose environment: immutable ECR image digest and DII private bind address.

The secret installer assumes the dedicated `MetaduskDIIProductionTradeMateCustomerSecretReaderRole` through the DII workload OIDC issuer. Do not copy customer credentials into Git, chat or the general identity configuration file.

## Network layout

- DII app: `metadusk-dii-production` Docker network, private listener `10.82.7.98:8788`.
- DB/KMS/STS egress proxy: host network, bound only to Docker gateway `172.18.0.1`; PostgreSQL forwards to the TradeMate RDS endpoint, STS and KMS use IPv6 dual-stack.
- Email/Access-certificate proxy: host network, bound only to `172.18.0.1:8080`, IPv6-first.
- The identity container can reach only these fixed local proxies for customer DB, KMS, workload signing and email/Access relay.

## Launch sequence

1. Apply and verify the TradeMate identity-security migrations using the TradeMate-owned migration workflow. The DII installer does not migrate the database.
2. Publish the immutable DII production image after PR checks pass.
3. Install the DII host CA bundle and root-only `identity.env`; verify the DII VPC Docker network gateway is `172.18.0.1`.
4. Start the DB/KMS/STS and email egress proxies.
5. Run the customer secret installer as root from the DII image/network, writing only `/etc/metadusk-dii/trademate-customer.env`.
6. Start `docker-compose.trademate-customer-production.yml`; wait for provider health and the application readiness check.
7. Route only DII's Worker service binding and the DII token-endpoint hostname through the dedicated DII VPC tunnel. Leave MTS's VPC, Worker binding, tunnel and routes unchanged.
8. Verify synthetic account lookup/authentication and metadata/rate-limit operations against the TradeMate staging tenant. Do not create real user accounts or send email during qualification.

## Explicit limitations

- This is a production DII deployment connected to the TradeMate staging tenant, not a TradeMate production customer database.
- Customer migrations must be applied and verified before DII readiness.
- The first-party DII-owned authority profile is a separate authority mode; it must not share TradeMate's account tables or secrets.
- No customer identity processing is allowed until the provider qualification, tunnel routing and final readiness checks all pass.
