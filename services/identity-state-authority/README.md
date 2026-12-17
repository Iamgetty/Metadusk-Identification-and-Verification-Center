# Metadusk DII Identity-State Authority

A separately operated, tenant-scoped durable state service for **DII standalone + first-party identity authority only**.

DII Identity Core remains database-free. It calls this service over a private API Gateway REST API authenticated with AWS IAM/SigV4. The state Lambda accesses Aurora only through the RDS Data API. DII receives no database URL, database password, Secrets Manager permission or database network path.

## Selected AWS architecture

- Region: `eu-north-1`.
- Database: Aurora PostgreSQL-Compatible Edition 16.16, Serverless v2.
- Existing VPC: `vpc-0f70c1ea3d369e288`.
- Private DB subnets: `subnet-07c038b441fa7ae4b` (`eu-north-1a`) and `subnet-01156d5ea16f4b43c` (`eu-north-1b`).
- Aurora storage is encrypted, private, deletion-protected, with 35-day automated backup retention.
- RDS Data API provides HTTPS-based database access without Lambda-managed database sockets or connection pools.
- Private API Gateway is reachable through an execute-api interface endpoint with endpoint-specific DNS (`privateDnsEnabled=false`), avoiding a VPC-wide execute-api DNS override; requests include signed `x-apigw-api-id` and require the existing DII production runtime IAM role.
- State API Lambda is outside the VPC and can invoke only the RDS Data API against this cluster using its dedicated least-privilege database secret.
- A separate migration Lambda receives the RDS-managed master secret. The state API Lambda cannot read that secret.
- Runtime DB grants are column/table scoped; tenant tables use FORCE ROW LEVEL SECURITY.

## Local checks

~~~sh
npm install
npm test
npm run typecheck
CDK_DEFAULT_ACCOUNT=661406600284 CDK_DEFAULT_REGION=eu-north-1 npm run cdk:synth
~~~

No command in this README deploys infrastructure. Review the synthesized template and `cdk diff` before any deployment.

## API contract (initial implementation)

One private IAM-authenticated POST route accepts a strict JSON operation envelope:

- `healthCheck` (checks the required schema migration)
- `registerIdentity`
- `getIdentity`
- `getIdentityByIdentifier` (email value only; DII normalizes and derives fingerprints for every retained identifier-key version)
- `updateIdentityProfile` (optimistic identity-version check; DII derives and atomically replaces email fingerprints)
- `setIdentityStatus` (optimistic identity-version check)
- `createOrganizationRelationship`, `listOrganizationRelationships`, `setOrganizationRelationshipState`
- `recordProofingDecision`, `listProofingDecisions` (decision references only; no provider payload)
- `createPrivacyRequest`, `getPrivacyRequest`, `setPrivacyRequestState` (deletion cannot be marked complete until the MAS revocation/erasure saga is implemented)
- `readAuditHistory`

The caller principal is derived from API Gateway's authenticated AWS IAM context. A caller-supplied tenant/client pair is accepted only when it matches an active server-provisioned binding for that IAM principal. Tenant context is set transaction-locally before any tenant-owned query. The binding's `operation_set_version` is checked against an immutable server-side allow-list. `dii-state-v1` and `dii-state-readonly-v1` retain their original limited scopes; the expanded scopes are `dii-state-v1.2` and `dii-state-readonly-v1.2`. New operations never silently expand an existing binding. The privileged `scripts/provision-tenant-binding.mjs` command creates bindings using the master secret; it must be run only by an operator role and is not callable through the DII API.

Registration atomically commits the tenant/client/request reference, keyed request digest, identity record, keyed identifier fingerprints and privacy-minimized audit event. The unique reservation key is `(tenant_id, client_id, registration_request_ref)`. Exact retries return the original result; changed-content reuse returns a conflict without revealing the prior subject reference.

The owner approved AWS KMS HMAC_256 custody for registration request MACs and identifier fingerprints on 2026-12-18. The branch now wires the KMS MAC provider into registration, email lookup and profile updates: DII applies the approved v0.2 normalization, constructs canonical bytes, generates registration MACs and derives email fingerprints for every retained key version inside the trusted state-authority boundary. The API rejects caller-supplied request digests, key-version labels and identifier fingerprints. Exact registration retries recompute the request MAC under the historical key version stored with the original reservation, so key rotation does not break idempotent retries; unavailable historical keys fail closed. Email is the only identifier profile enabled in this integration; phone, government ID and provider-subject fingerprints remain disabled pending their own approved normalization contracts. The verified MAS v0.1 registration adapter now maps credential-free identity attributes into this DII API and returns the stable subject reference. The MAS IdentityRegistrationService preserves raw identity strings and delegates normalization to DII. No KMS keys, aliases, IAM permissions or runtime keyring values have been provisioned. The DII SigV4 client and adapter remain branch foundations; production route/runtime wiring and key provisioning are not complete. Do not enable production registration until approved keys/IAM are provisioned, the runtime is wired, and all qualification gates pass.


The current state API contract version is `1.2.0`; `healthCheck` verifies that schema migration `0001` is present before returning `ready`.

## Ownership exclusions

This service must never store passwords/password verifiers, passkeys, MFA factors or secrets, authentication challenges, sessions, refresh/access tokens, signing private keys, raw proofing documents, biometrics, or raw MTS/provider payloads.

- MAS remains the authentication and credential authority.
- MIS remains storage-only and is not a fallback or identity authority.
- Delegated identity remains customer-authoritative.
- Customer-owned DB mode remains customer-owned.
- MIS + first-party remains unresolved and excluded.
- MTS remains zero-database/transient.
- TradeMate is not a DII launch dependency.

## Provisioning and launch gates

The CDK stack imports existing VPC/subnet/security-group resources and must not replace or mutate the DII host, existing SGs, existing VPC endpoints or TradeMate resources. The stack adds a dedicated execute-api VPC endpoint and an Aurora cluster; its exact synthesized diff must be reviewed.

The stack is not yet approved for deployment. A preliminary compute-only estimate is recorded in [DII-AURORA-COST-ESTIMATE-2026-12-17.md](../../docs/operations/DII-AURORA-COST-ESTIMATE-2026-12-17.md); it is not a full monthly cost estimate. Before provisioning, complete the regional cost review and approve Serverless v2 capacity, reader count, API endpoint cost, Secrets Manager, Lambda, backup/storage and data transfer. After deployment, provision tenant/client bindings through a separate privileged control-plane workflow; never let a DII request self-register its own tenant binding.

Production qualification also requires real Aurora integration tests, tenant-isolation/concurrency/retry tests, backup/restore exercise, operational runbooks, independent security/privacy review, canonicalization/key-lifecycle approval, and DII/MAS v0.2 integration.

The owner-approved DII/MAS registration v0.2 normalization and canonical framing are implemented in `src/registration-normalization-v02.mjs` and `src/registration-canonical-v02.mjs`. The trusted handler derives registration MACs and email fingerprints through `src/registration-authority-v02.mjs`; no caller-supplied digest or fingerprint is accepted. Email is currently the only enabled identifier profile. Phone, government-ID and provider-subject profiles remain disabled pending separately approved typed normalization contracts.
