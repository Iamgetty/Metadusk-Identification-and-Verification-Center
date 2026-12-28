# DII independent audit checkpoint witness

This is a DII-only AWS Lambda/API Gateway service. It is intentionally separate from the Cloudflare Durable Object that stores primary DII identity state.

## Endpoints

All requests are authenticated with a bearer token stored in AWS Secrets Manager. Responses use the `{ ok, result }` envelope expected by DII's existing `createHttpPortableAuditCheckpointWitness` adapter.

- `POST /v1/dii/audit-witness/health`
- `POST /v1/dii/audit-witness/read`
- `POST /v1/dii/audit-witness/advance`

The Lambda verifies Ed25519 signatures over the exact canonical checkpoint tuple used by DII:
`[version, keyId, tenantId, treeSize, rootHash, issuedAt]`.

## State and immutability

- DynamoDB stores one authoritative checkpoint per tenant.
- The witness independently verifies the new checkpoint signature and RFC 6962 consistency proof against its currently stored checkpoint before writing.
- `UpdateItem` uses a conditional expression against the expected prior tree size and root hash. A stale writer, concurrent fork, or rollback attempt returns `advanced: false`.
- DynamoDB compare-and-set advances the authoritative checkpoint first; S3 Object Lock in COMPLIANCE mode archives it immediately afterward. If the archive write fails, reads remain repairable and a repeated advance writes the missing archive. The service fails closed on rollback or fork indicators.
- The witness compares the latest padded tree-size/root in the immutable S3 object index with DynamoDB on every read. A DynamoDB rollback behind a newer immutable archive, or two roots at the same tree size, fails closed.
- The archive stores checkpoint metadata only. It does not store credential records, identity attributes, proofing documents, holder keys or raw audit events.
- DynamoDB point-in-time recovery and S3 versioning/Object Lock are enabled by the template. The KMS key, witness table, archive bucket and generated token secret all have CloudFormation `DeletionPolicy` and `UpdateReplacePolicy` set to `Retain`.

## Provisioned durable resources

The checkpoint table, archive bucket, KMS key and bearer-token secret are provisioned and verified independently before the Lambda/API runtime stack is deployed. The runtime stack references these existing resources and does not create, replace or delete them. The archive bucket must have versioning, KMS encryption, a 365-day COMPLIANCE default retention rule, and public access blocked; the DynamoDB table must have point-in-time recovery enabled.

## Required deployment inputs

The SAM template deliberately has no default for:
- `AuditCheckpointTableName`, `AuditCheckpointArchiveBucketName`, `AuditArchiveKmsKeyArn`, and `AuditWitnessTokenSecretArn`: exact identifiers for the provisioned DII-only resources.
- `AuditPublicKeysJson`: base64-encoded JSON for DII's trusted Ed25519 audit verification public-key set.
- `AuditRetentionDays`: approved retention period for COMPLIANCE Object Lock. Once objects are locked, retention cannot be shortened.

The template creates a random bearer token in Secrets Manager. After a separately approved deployment, that token must be installed as a secret on the dedicated DII State Authority Worker. Do not put it in source, TOML, a plain-text variable, or a shared Worker.

## Durable Object backup and recovery

The primary DII state store is a SQLite-backed Cloudflare Durable Object, not a customer database. Cloudflare provides:
- Native point-in-time recovery for SQLite-backed Durable Objects for up to 30 days, using storage bookmarks and `onNextSessionRestoreBookmark()`.
- A namespace objects API to enumerate stored Durable Object instances.
- An export API that downloads an individual object's SQLite database and WAL as a ZIP; incomplete exports include an `INCOMPLETE.txt` marker.

References:
- [SQLite-backed Durable Object Storage and PITR](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)
- [List objects in a Durable Object namespace](https://developers.cloudflare.com/api/durable-objects/namespaces/objects/methods/list/)
- [Export a Durable Object SQLite database](https://developers.cloudflare.com/api/durable-objects/namespaces/methods/export/)

The 30-day PITR facility is not a substitute for independent long-term backups. A DII-only scheduled export process must enumerate all stored objects, export each database, reject incomplete archives, and store verified encrypted exports in a separate immutable backup bucket. A controlled restore drill must prove that a tenant can be restored without affecting another tenant. This backup pipeline and restore drill are not yet deployed or qualified.

## Local checks

The handler exposes `createWitnessHandler` so tests can inject fake AWS clients without connecting to AWS. The tests live in `apps/identity-core/test/dii-audit-witness.test.mjs` and are included in the Identity Core Node test glob.

## Current integration status

The AWS handler, resource template and unit tests are implemented in this PR. The Cloudflare State Authority now signs audit receipts/checkpoints through the dedicated DII signer service binding, persists an incremental SQLite Merkle-node index, creates logarithmic inclusion/consistency proofs, and advances this witness before returning success for audited identity mutations. It serializes index/witness work per tenant and hashes subject references before persistence. The integration remains unconfigured and unqualified until the DII-only AWS witness stack is deployed, its generated token is installed as a secret on `metadusk-dii-state-authority`, and the witness URL/token and trusted audit public-key set are configured. First-party DII calls the State Authority through the dedicated `metadusk-dii-edge` Worker and its `DII_STATE_AUTHORITY` service binding; it does not use the shared `metadusk-identity` Worker or its MTS binding. The DII backend uses `IDENTITY_DII_STATE_AUTHORITY_URL` and `IDENTITY_DII_STATE_AUTHORITY_TOKEN`; the adapter calls the dedicated `/internal/dii-state-authority/v1/dii/identity-state/` route. Existing shared/delegated routes and MTS bindings remain unchanged. The live Worker binding and secrets remain separate deployment actions. Durable Object encrypted backup/export, restore testing, and independent security/privacy assessment also remain open. No production resources, IAM roles, secrets, API Gateway routes, buckets or tables have been created by this PR.
