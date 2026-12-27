> **SUPERSEDED FOR FIRST-PARTY DII LAUNCH (2026-12-27).** This guide describes the legacy PostgreSQL-backed `first-party-production` profile and DII-local authentication ownership. Do not use it for first-party standalone production. The approved architecture uses the separate DII State Authority and MAS-owned authentication. Follow [the canonical DII launch path](../../../docs/launch/DII-CANONICAL-LAUNCH-PATH.md). Customer-selected PostgreSQL storage remains a separate customer storage mode.

# First-party production installation

This profile runs Metadusk as the identity authority. DII owns registration, password authentication, email verification, MFA, recovery, sessions, OAuth/OIDC state, revocation and account lifecycle. It is a production runtime profile, not a production release approval.

## Persistence and ownership

The database is a customer-supplied storage plug-in, not a DII infrastructure dependency. DII must never create, provision, purchase, or operate a PostgreSQL instance for this profile. When a customer selects the customer-owned database mode, connect to a database that customer already owns and controls. If no customer database has been selected, do not manufacture one in the DII AWS account or reuse another product's database; use a separately qualified storage mode instead.

- Connect only to a customer-provided PostgreSQL database for this installation. The customer owns the database and supplies its endpoint, credentials, TLS trust material, schema approval, backups, retention, network policy and availability.
- The customer controls database credentials, migration approval, backups, retention, network policy and availability.
- Use a separate migration role for schema changes and a non-owner runtime role for the running service.
- The runtime accepts only `IDENTITY_CUSTOMER_DATABASE_URL`; do not set `DATABASE_URL` or `IDENTITY_DATABASE_URL`.
- Runtime startup calls the least-privilege role check and read-only migration/checksum verification. It never migrates the customer database.
- PostgreSQL TLS certificate verification is enabled for remote databases by the bundled PostgreSQL adapter. Do not include connection-string options such as `sslmode`, `sslrootcert`, `sslcert`, `sslkey` or `sslpassword`; these can override driver TLS settings. Configure a private CA with `IDENTITY_POSTGRES_SSL_CA_FILE` (or the protected inline CA setting) and, when needed, `IDENTITY_POSTGRES_SSL_SERVERNAME`.

## Customer-controlled migration procedure

1. Review the versioned SQL files in `apps/identity-core/migrations/` as part of the customer's change-control process.
2. Back up the database and apply the ordered migration bundle using the customer's approved migration role. The repository's explicit `npm run migrate` command is an operator-invoked migration utility; if used, run it as a separate controlled migration job with `DATABASE_URL` set only to the migration-role connection. Never place that migration credential in the DII runtime environment.
3. Confirm that the migration history table contains the complete versions and matching checksums for the release.
4. Configure `IDENTITY_CUSTOMER_DATABASE_URL` with the restricted runtime role. The runtime must not own the database, public schema, or application objects, must not be a superuser, and must not bypass RLS.
5. Start DII only after the schema has been independently reviewed and applied. Startup verifies migration versions and checksums without writing to the schema.

Do not enable automatic migration. `IDENTITY_AUTO_MIGRATE=false` is mandatory.

## Required production dependencies

- **Signing:** `builtin:aws-kms`, using pre-provisioned, enabled Ed25519 KMS keys. The runtime role receives only the required signing and public-key inspection permissions. Configure active and verification key IDs and keep signing keys in the approved tenant namespace.

### AWS KMS key policy and rotation

- Provision Ed25519 signing keys with `KeySpec=ECC_NIST_EDWARDS25519`, `KeyUsage=SIGN_VERIFY` and `Enabled=true`. Configure each key by its key ARN or key UUID; alias paths are not accepted as signing key IDs.
- Apply these exact resource tags to every active, next and retained verification key: `metadusk:tenant-id=<IDENTITY_KMS_TENANT_ID>`, `metadusk:key-namespace=<IDENTITY_KMS_KEY_NAMESPACE>` and `metadusk:purpose=identity-signing`. Startup rejects keys outside that tenant/namespace/purpose.
- Scope the DII runtime role to `kms:DescribeKey`, `kms:GetPublicKey`, `kms:ListResourceTags` and `kms:Sign` on the explicitly configured key ARNs only. Do not grant key creation, key-policy mutation, disablement or deletion permissions to the runtime.
- For rotation, provision and tag the next key first. Add both old and next key IDs to `IDENTITY_KMS_VERIFY_KEY_IDS`, set `IDENTITY_KMS_NEXT_KEY_ID`, and qualify signing/JWKS behavior before the approved rollout changes `IDENTITY_KMS_ACTIVE_KEY_ID` to the new key. Keep the old key in the verification set until every token signed with it has expired plus the configured verification grace period; only then remove it in a later controlled release. Never delete an old key while any valid token may still reference it.
- The KMS adapter validates key type, state, tenant tags, namespace tags and purpose tags, and supports pre-provisioned key rotation. CI exercises the adapter with synthetic keys; it does not replace AWS account/IAM/key-policy qualification.
- **Rate limiting:** `builtin:postgres`, using the runtime's injected customer database pool. Configure a tenant-bound HMAC key; no process-local fallback is permitted.
- **MFA:** provide a 32-byte base64url encryption key through an owner-only secret file. Do not commit or log it.
- **Email:** `builtin:cloudflare-relay`, with a health-checked relay and the DII AWS workload OIDC signing configuration. Email delivery is required for verification and account recovery.
- **Runtime:** Node.js 24+, HTTPS issuer and audiences, health checks, private origin/network policy, graceful shutdown and production release approval.

## Release gate

The example environment file is deliberately non-deployable. Replace placeholders through the approved secret/configuration process, complete database, signer, email, rate-limit, MFA, recovery and cross-instance qualification, and obtain explicit release approval. Set `IDENTITY_PRODUCTION_RELEASE_APPROVED=true` only as part of that approved release.

This profile does not authorize changes to AWS, Cloudflare, DNS, tunnels, Workers, routes or live identity traffic. Infrastructure activation and production rollout require separate explicit approval.


## Separate first-party runtime deployment

The first-party authority runs as a separate DII service instance. Its optional customer-database plug-in must point to a database supplied and controlled by the customer selecting that storage mode. DII does not provision a database for this service. It must not reuse the TradeMate delegated tenant's database, runtime credentials, or account lifecycle.

- Use only `docker-compose.first-party-egress-production.yml` together with `docker-compose.first-party-production.yml` for this first-party deployment. Do not include the TradeMate customer/base Compose overlay or any TradeMate database-egress service. The first-party service listens only on the verified DII private host address `10.80.1.64`, port `8789`; it is not exposed publicly until its own DII VPC Service and Worker route are qualified.
- This Compose profile is specifically the PostgreSQL-backed first-party runtime (`IDENTITY_PERSISTENCE=postgres`). It cannot be deployed until the selecting customer supplies an existing PostgreSQL database, its runtime credentials, CA certificate and exact certificate DNS SAN. Copy this template to `/etc/metadusk-dii/first-party.env` with owner `root:root`, mode `0600` only after those customer-owned inputs are approved. Populate the runtime HMAC key, MFA encryption-key file and approved API issuer as well. Do not use the TradeMate `trademate` database or its restricted runtime credentials. If no customer database has been selected, do not use these Compose files or create a database on the customer's behalf; a different persistence profile must be separately implemented and qualified first.
- Apply the migration bundle using the separate first-party migration role through customer change control. The first-party runtime role remains non-owner and does not apply migrations.
- After the customer has supplied the selected database connection and CA, the required secrets are configured, and the first-party preflight passes, set `DII_IMAGE` to the immutable image digest approved for this release. Install the separate first-party egress environment at `/etc/metadusk-dii/first-party-egress.env` with owner `root:root`, mode `0600`; use the matching example template and populate the exact IAM role, issuer, and KMS key allowlist approved for the DII deployment. Do not add any TradeMate RDS variables. The egress file's `IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN`, `IDENTITY_AWS_WORKLOAD_ISSUER`, `IDENTITY_AWS_WORKLOAD_KMS_KEY_ID`, and `IDENTITY_AWS_WORKLOAD_KMS_KID` must exactly match the corresponding first-party runtime settings; its `IDENTITY_KMS_ALLOWED_KEY_IDS` must include the active, next, and workload-signing KMS key IDs.

```sh
docker compose \
  -f apps/identity-core/deploy/docker-compose.first-party-egress-production.yml \
  up -d dii-first-party-aws-egress dii-first-party-email-egress

docker compose \
  -f apps/identity-core/deploy/docker-compose.first-party-egress-production.yml \
  -f apps/identity-core/deploy/docker-compose.first-party-production.yml \
  up -d identity-first-party
```

### Guarded first-party release deployment

Create `/etc/metadusk-dii/first-party-image.env` from `identity-first-party-image.env.example`. Set `DII_IMAGE` to the exact immutable ECR digest and `DII_SOURCE_COMMIT` to its 40-character source commit; keep `DII_BIND_ADDRESS=10.80.1.64`. This file contains no secrets and must be `root:root`, mode `0600`. The helper also requires the first-party identity and egress environment files to be root-owned mode `0600` or `0640`.

Use the dedicated first-party deployment helper, not the delegated `deploy-dii-production.sh`. It defaults to `--check`. Apply requires the approved release flag and `DII_FIRST_PARTY_DEPLOY_APPROVED=true` in the invoking shell. It verifies SLSA provenance and SPDX SBOM for the exact image before pulling, runs static preflight, starts only DII-dedicated egress services, performs live provider qualification with the qualification-only release flag forced false, then starts and health-checks the first-party API. It never changes Cloudflare, VPC services, Worker bindings, routes, DNS or public traffic.

```sh
cd /opt/metadusk-dii/release/apps/identity-core
bash deploy/scripts/deploy-dii-first-party-production.sh --check
# Apply is a separate production action and requires explicit approval:
DII_FIRST_PARTY_DEPLOY_APPROVED=true \
  bash deploy/scripts/deploy-dii-first-party-production.sh --apply
```

The dedicated egress stack starts only the AWS KMS/STS/OIDC signer and the DII email relay proxy. It does not start, mount, or route to the TradeMate database proxy.

- The first-party API requires its own Cloudflare Worker/VPC Service route to private port `8789`. Do not change the existing MTS VPC Service or Worker binding when creating it.
- DII does not need an RDS instance, DB subnet group, or DII-owned database to launch. The customer-database mode is an optional plug-in: the customer supplies an existing database endpoint and owns its provisioning, backup policy, availability and lifecycle. Do not create AWS RDS resources for DII or treat an AWS account database-provisioning restriction as a DII launch blocker.
