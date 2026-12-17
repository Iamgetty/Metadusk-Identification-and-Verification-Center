# DII — Digital Identity Infrastructure

DII is the identity-authority service within Metadusk Identity. It owns identity lifecycle, authentication, sessions, MFA/account security, organisation membership, authorization, application registration, OAuth/OIDC and federation.

## Service boundary

- Service ID: `metadusk-dii`
- Runtime: Node.js 24+
- Runtime implementation: `apps/identity-core`
- Default port: `8788`
- Health: `/health/live` and `/health/ready`

The service directory is the stable DII service boundary. The existing implementation remains in `apps/identity-core` so current imports, migrations, Docker build context, deployment definitions and CI paths continue to work while the service is separated.

## Standalone + first-party durable state authority — 2026-12-17

The owner selected a separate Metadusk identity-state service backed by Aurora PostgreSQL 16.16 Serverless v2 in AWS eu-north-1. Identity Core remains database-free and calls the service over a private IAM-authenticated API Gateway endpoint; the state Lambda uses RDS Data API. DII receives no DB credentials or direct DB connection. See [the state-authority implementation](../../services/identity-state-authority/README.md) and [the selected architecture ADR](../../docs/architecture/ADR-DII-AURORA-POSTGRESQL-IDENTITY-STATE-AUTHORITY.md).

This is scoped to standalone + first-party only. Delegated identity and customer-owned DB modes are unchanged; MIS + first-party remains unresolved. The state service and Identity Core integration are not yet production-qualified.

## Run

From this directory:

```sh
npm run install:runtime
npm start
```

## Tests and operations

```sh
npm test
npm run migrate
npm run preflight
npm run smoke
```

DII supports database-free operation. A customer-owned database integration is optional and must be explicitly configured by that customer; it is not a DII prerequisite and does not imply a Metadusk-owned database. In database-free/delegated mode, the configured customer authority/provider owns the state it is responsible for. Do not silently fall back to process-local or Metadusk-owned persistence. See the [DII/MTS database ownership contract](../../docs/architecture/DII-MTS-DATABASE-OWNERSHIP-AND-OPERATING-MODES.md).

## Deployment

Use the current DII runtime and deployment assets under `apps/identity-core` until deployment packaging is explicitly migrated. This service wrapper does not provision infrastructure or change production routing.
