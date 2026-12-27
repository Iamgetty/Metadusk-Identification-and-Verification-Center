> **Current inventory pointer (2026-12-27):** this file is a chronological engineering record. Earlier statements below that the State Authority token, witness, archive or signer were absent are historical and were superseded by later provisioning. Use [the canonical DII launch path](../launch/DII-CANONICAL-LAUNCH-PATH.md) for the current read-only AWS/Cloudflare inventory and remaining conformance work.

# DII zero-additional-infrastructure audit and recovery track

## Verified storage baseline

- The existing bucket is `metadusk-dii-kms-signer-artifacts-661406600284-eu-north-1` in `eu-north-1`.
- Bucket versioning is enabled and Object Lock capability is enabled.
- AES256 encryption and all S3 Block Public Access protections remain enabled.
- Lifecycle cleanup remains 30 days for current objects and noncurrent versions, with incomplete multipart uploads aborted after 7 days.
- No bucket-wide default retention is configured because this bucket also stores DII signer deployment artifacts.
- The dedicated `dii-state-authority-backups/` prefix now contains a native Cloudflare Durable Object export and manifest from the isolated recovery qualification tenant. Both S3 objects have per-object COMPLIANCE retention and were read back successfully; see the recorded exercise below.

## Per-object COMPLIANCE uploader

`apps/identity-core/scripts/upload-dii-state-authority-backup.mjs` is the explicit upload path. It:

1. Accepts only a version-1 manifest with a constrained namespace ID, unique object IDs, and SHA-256 digests.
2. Verifies each local ZIP against the manifest before upload.
3. Writes only beneath `dii-state-authority-backups/<namespaceId>/`.
4. Supplies `ObjectLockMode=COMPLIANCE` and a per-object retain-until date (30 days by default) on every `PutObject`.
5. Supports raw `.zip` exports and the Cloudflare export transport (`.zip.gz.b64` with manifest-level `encoding=base64` and `compression=gzip`); for the latter it validates base64, decompresses gzip, checks the ZIP/main.sqlite marker and rejects `INCOMPLETE.txt` before hashing the compressed archive payload.
6. Reads each object back with `HeadObject` and fails unless COMPLIANCE mode, retention date, AES256 encryption, object length, and SHA-256 metadata all match.

Run from `apps/identity-core` after an independently authorized export has produced its manifest and ZIPs:

```sh
DII_BACKUP_RETENTION_DAYS=30 npm run backup:upload -- /secure/path/manifest.json /secure/path/archive
```

The executing identity needs narrowly scoped `s3:PutObject` and `s3:PutObjectRetention` for the dedicated prefix and `s3:HeadObject`/read access needed for verification. Do not grant these permissions by widening the shared DII/MTS EC2 instance role. Use an already-approved DII-only execution identity; no new identity or infrastructure has been provisioned here.


## Read-only SQLite recovery qualification contract

`apps/identity-core/src/dii-state-authority-recovery-contract.mjs` adds a read-only database qualification function with automated tests. It checks SQLite integrity, required DII tables, exact tenant binding, contiguous audit sequence and proof-field shape, Merkle tree-size agreement, persisted state JSON, and idempotency records. The test suite includes valid-fixture, wrong-tenant, Merkle discontinuity, and malformed-state rejection cases.

This is a validation layer for a future isolated restore runner. It does not export a Durable Object, authenticate a restore request, import SQLite, verify cryptographic signatures with the production signer, or compare the restored checkpoint to the independent witness. It must not be represented as a completed restore or production recovery mechanism. CI must pass on the current PR head before this code is considered qualified.

## Restore qualification — isolated test restore passed; production recovery remains gated

Cloudflare's native export endpoint can export a SQLite-backed Durable Object, but the deployed application has no native authenticated SQLite import endpoint. The exercise below therefore performed a controlled row-level restore through the Cloudflare Durable Object SQL API into a separate test tenant object. This is a real isolated test restore of the exported test snapshot, not a byte-for-byte SQLite import and not a production tenant recovery.

Production recovery still requires a versioned, authenticated restore mechanism that:
- imports only into a reserved isolated test namespace/object;
- validates schema version, tenant binding, audit sequence continuity, Merkle state, signed checkpoint and witness monotonicity;
- refuses rollback below the independently witnessed checkpoint;
- verifies post-restore reads and audit receipt signatures against pre-export expected values;
- emits a machine-readable restore report and never targets production by default.

The recovery test tenant contained no audit events, so signature verification, non-empty Merkle proof restoration, and independent witness monotonicity were not exercised. Do not describe this limited test as production recovery readiness.

## Completed recovery exercise — 2026-12-18

- Cloudflare namespace: `metadusk-dii-state-authority_DiiTenantState` (SQLite-backed, existing DII namespace).
- Source test object/tenant: `dii-recovery-qualification-20261218`. This was created specifically for this recovery test; it is not a production customer tenant.
- The namespace listed zero stored objects before the test. There was no existing production tenant snapshot available to export.
- Native Cloudflare export produced a ZIP containing `main.sqlite`, `main.sqlite-wal`, and `BOOKMARK.txt`; no `INCOMPLETE.txt` was present. The downloaded archive passed SQLite `PRAGMA integrity_check = ok` and contained all six DII tables.
- The export was gzip-compressed and base64-encoded for transport to S3. S3 object: `dii-state-authority-backups/dii-recovery-qualification-20261218/52bff4f641140051bf515811cfee44233b6f4b30751bce6904f5609c0f140951.zip.gz.b64`.
- Archive SHA-256: `52bff4f641140051bf515811cfee44233b6f4b30751bce6904f5609c0f140951`. Downloaded S3 content was decoded and its SHA-256 rechecked before decompression and ZIP validation.
- S3 archive and manifest both read back with `ObjectLockMode=COMPLIANCE`, AES256 encryption, and retention through `2027-01-17T22:35:50Z`. Archive S3 version ID: `Nc3hqn_1im5yyBSZz7j5aPLvE5B3qjiU`. Bucket versioning is enabled.
- A first binary-transport attempt left one unreferenced `.zip.gz` object in the same prefix; its body-length/readback check failed, so it is explicitly not part of the manifest-backed backup and must not be used for restore. S3 COMPLIANCE retention prevents deleting that failed attempt before its retention date. The authoritative archive is the `.zip.gz.b64` object named above; its downloaded payload hash and ZIP contents were verified.
- The archive rows were restored into a distinct isolated test tenant object: `dii-recovery-restore-20261218`. Separate post-write reads verified tenant binding, the restored state marker, the idempotency record, all six required tables, and Merkle tree size 0. The source and target are separate tenant objects; no production tenant or MTS/MIS resource was changed.
- This proves an actual COMPLIANCE-retained Cloudflare DO export, S3 upload/download/digest verification, and isolated row-level restore for a test tenant. It does not prove recovery of production tenant data, non-empty audit history, cryptographic receipt signatures, or independent witness state.

## Isolation, cost and release controls

- Do not change the shared MTS/MIS resources, shared Worker, or production tenant state.
- The DII-only AWS witness resources listed in this runbook are deployed. No MTS/shared-tunnel resources, public IPs, or unrelated subscriptions are part of this track.
- A witness on the existing DII EC2 host is not independent of the AWS account, EC2 host, or AWS control plane.
- DII remains fail-closed for audited production mutations until signer/witness qualification and a successful isolated restore/import test are evidenced.
- Do not describe the archive as immutable or recovery-ready until at least one real backup object has verified per-object COMPLIANCE retention and a real isolated restore has passed.

## Independent witness checkpoint service — deployed; Cloudflare integration and full recovery requalification pending

`apps/identity-core/src/dii-witness-checkpoint-contract.mjs` now provides a pure checkpoint-advance contract. It verifies the checkpoint digest, tenant binding, genesis linkage, monotonic audit tree size, equal-size root consistency, previous-checkpoint linkage, and non-decreasing witness time. Regression tests cover valid genesis/advance, rollback rejection, equal-size conflict, broken chain linkage, and digest tampering.

This is application-level validation only. It does not persist a checkpoint, sign or authenticate a witness response, or establish operational independence. The separate AWS witness is now provisioned as described below. The Cloudflare State Authority Worker now has the non-secret `DII_AUDIT_WITNESS_URL` variable set, while `DII_AUDIT_WITNESS_TOKEN` and `DII_STATE_AUTHORITY_TOKEN` secret bindings remain absent. The DII MAS runtime also still needs its `IDENTITY_MAS_STATE_AUTHORITY_URL` and `IDENTITY_MAS_STATE_AUTHORITY_TOKEN` configuration. The worker-to-witness authentication and a valid signed-checkpoint restore drill remain release blockers.


## Independent AWS witness deployment — 2026-12-19

- CloudFormation stack: `metadusk-dii-audit-witness-v3` in `eu-north-1`.
- Runtime: Lambda `metadusk-dii-audit-witness-v3` behind a dedicated API Gateway HTTP API at `https://pmzhwvuz1a.execute-api.eu-north-1.amazonaws.com/prod`.
- Checkpoint table: `metadusk-dii-audit-witness-v2`; point-in-time recovery is enabled.
- Immutable archive: `metadusk-dii-audit-checkpoints-v2-661406600284-eu-north-1`; bucket versioning, KMS encryption, public-access blocking, HTTPS-only policy and 365-day COMPLIANCE default retention are enabled.
- Archive KMS key: a dedicated DII-only key, with its identifier kept out of source documentation. The two existing DII Ed25519 public verification keys are pinned in the runtime configuration; no new production signing key was created.
- The deployment workflow's live health qualification passed for atomic checkpoint capability, PITR, archive consistency, and immutable retention. The follow-up negative test rejects a malformed/invalid synthetic checkpoint signature and confirms that the synthetic tenant remains unchanged.
- The bearer token remains in AWS Secrets Manager and is retrieved only by the deployment workflow for authenticated health/drill calls. It is not stored in GitHub source or printed in logs.
- The deployed Cloudflare Worker `metadusk-dii-state-authority` has the non-secret `DII_AUDIT_WITNESS_URL` binding set to the AWS API endpoint. Its `DII_AUDIT_WITNESS_TOKEN` and `DII_STATE_AUTHORITY_TOKEN` secret bindings remain absent. The existing DII signer service binding, signer secret binding, and Durable Object namespace were preserved. The AWS witness is therefore independently healthy but not yet authenticated/connected to live State Authority operations.
- The previous failed first stack attempt left an unused empty DynamoDB table, one unused KMS key, and one unused generated Secrets Manager secret retained outside CloudFormation. They were not deleted or repurposed; cleanup requires a separate explicit destructive-resource approval. The second attempt's durable resources are the ones reused by the live v3 stack.
- The negative test is not a full recovery drill: it proves invalid signatures fail closed and do not mutate state. A valid signed checkpoint advance, archive write/readback, monotonic rollback rejection, and isolated restore/import against a non-empty synthetic tenant are still required before State Authority can be production-qualified.

## Current production namespace backup — 2026-12-21 (export only; restore not performed)

A read-only inventory of the deployed production Durable Object namespace `fc94a3669af941759cf9b0c1ae2ae259` found two objects with stored data. Both were exported through Cloudflare's native Durable Object export endpoint and persisted to the existing signer-artifacts bucket. This is a production snapshot, distinct from the isolated qualification-tenant exercise above.

- S3 prefix: `s3://metadusk-dii-kms-signer-artifacts-661406600284-eu-north-1/dii-state-authority-backups/fc94a3669af941759cf9b0c1ae2ae259/`.
- Manifest SHA-256: `63ebda7de0616da1bba8088bb73eb016c282746e264875a45cea8b0db549b37f`.
- Manifest records exactly two object IDs, their SHA-256 digests over the gzip-compressed export payloads, and the Cloudflare recovery bookmarks.
- Exported ZIP64 archives were checked for central-directory consistency, all three entry CRCs and sizes, the SQLite file header, `main.sqlite`, `main.sqlite-wal`, `BOOKMARK.txt`, and absence of `INCOMPLETE.txt`.
- Both S3 objects were downloaded again. Their base64/gzip transport digests matched the manifest; decompression, ZIP entry CRC/size checks, SQLite header and bookmark comparisons passed.
- Both archive objects and the manifest use AES256 server-side encryption and per-object S3 Object Lock COMPLIANCE retention. Archive retention is through approximately 2027-01-20 14:54–14:55 UTC; manifest retention is through 2027-01-20 14:56:32 UTC.
- The existing bucket lifecycle expires objects after 30 days. The per-object COMPLIANCE retention protects this snapshot for the recorded retention period; this is not a permanent backup strategy.

This operation did not create infrastructure, change production Durable Objects, rotate secrets, or alter Worker bindings. It is an export and verified S3 readback only. A SQLite `PRAGMA integrity_check`, authenticated restore/import, comparison against the independent witness, and isolated restore drill for these production objects have **not** been performed. Do not treat this snapshot as proof of production recovery readiness. The next recovery step must use a reserved isolated target and the approved fail-closed restore procedure; never import into the live production objects.

## Read-only recovery and witness requalification — 2026-12-25

The following was checked against the live AWS eu-north-1 and Cloudflare control planes. This section supersedes earlier statements in this runbook that the State Authority's witness token bindings were absent; it does not claim a successful authenticated production operation or restore.

### Independent AWS audit witness

- Lambda `metadusk-dii-audit-witness-v3` is present and reports `Active`, with `LastUpdateStatus=Successful`. It is fronted by the dedicated HTTP API `metadusk-dii-audit-witness-v3`; the deployed route is `POST /v1/dii/audit-witness/{proxy+}`. API Gateway route authorization is `NONE`; the Lambda application implements bearer-token validation. No request was sent to the endpoint during this inspection.
- The deployed State Authority Worker has the `DII_AUDIT_WITNESS_URL` plain-text binding and a `DII_AUDIT_WITNESS_TOKEN` secret binding. It also has its existing `DII_STATE_AUTHORITY_TOKEN` secret binding. Secret values were not read. The Worker architecture shows incoming DII service bindings from `metadusk-dii-edge` and the shared `metadusk-identity` gateway, and its outgoing `DII_SIGNER` service binding. This confirms configured wiring, not observed successful requests.
- The active witness table `metadusk-dii-audit-witness-v2` has one item and DynamoDB point-in-time recovery enabled for 35 days. The earlier `metadusk-dii-audit-witness` table is empty and has PITR disabled; it is not evidence of the current checkpoint. Neither table currently has DynamoDB deletion protection enabled.
- The DII audit checkpoint archive bucket has versioning, KMS encryption, all four S3 Block Public Access protections, an HTTPS-only bucket policy, and a 365-day COMPLIANCE default retention rule. Its only listed object is the current checkpoint archive; the object is in COMPLIANCE mode with retention through 2027-12-24.
- The current DynamoDB checkpoint and S3 archive agree on tenant, tree size 1 and root hash. The checkpoint signature was independently verified against the public key returned by AWS KMS for the matching Ed25519 key. The checkpoint is a genesis checkpoint (`treeSize=1`), not evidence of subsequent append-only advances.
- The separate DII signer deployment-artifacts bucket is not the audit checkpoint archive. It has versioning and Object Lock capability but no default retention rule, and a 30-day current/noncurrent lifecycle expiry. Do not use that bucket's settings as evidence for audit-checkpoint retention.
- The regional inventory returned no AWS Backup vaults and no AWS Config recorder in `eu-north-1`. This is a bounded regional inventory, not an account-wide claim.

### Remaining qualification

- No authenticated health request, valid checkpoint advance, invalid-signature negative request, concurrent-writer test, rollback/fork test, or witness recovery request was run in this inspection.
- Only a single genesis checkpoint is present. Ongoing monotonicity, multi-tenant isolation under load, and archive reconciliation after DynamoDB recovery remain unproven by this snapshot.
- No production Durable Object was restored. The earlier production namespace export/readback and isolated zero-audit-event row-level restore remain bounded evidence only; neither proves recovery of non-empty production audit history.
- A production restore/import rehearsal must use a separate isolated target and verify SQLite integrity, tenant binding, audit sequence, Merkle proofs, signed checkpoint and equality/monotonicity against the independent witness. It must not target live production objects.
- No AWS resources, Cloudflare settings, Worker bindings, routes, secrets, keys, production data, or MTS resources were changed or deleted. No secret values or customer identity records were retrieved.

Related privacy evidence: the DII State Authority Worker observability follow-up is recorded in [PR #500](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/pull/500), merged as `f8999c9ef5f0a4c2acd8bbfed48a144b51f83fba`. NP-01 remains open.
