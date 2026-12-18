# DII zero-additional-infrastructure audit and recovery track

## Verified storage baseline

- The existing bucket is `metadusk-dii-kms-signer-artifacts-661406600284-eu-north-1` in `eu-north-1`.
- Bucket versioning is enabled and Object Lock capability is enabled.
- AES256 encryption and all S3 Block Public Access protections remain enabled.
- Lifecycle cleanup remains 30 days for current objects and noncurrent versions, with incomplete multipart uploads aborted after 7 days.
- No bucket-wide default retention is configured because this bucket also stores DII signer deployment artifacts.
- A live list of the dedicated `dii-state-authority-backups/` prefix returned no objects at the latest check. No backup has therefore been uploaded or read-back qualified yet.

## Per-object COMPLIANCE uploader

`apps/identity-core/scripts/upload-dii-state-authority-backup.mjs` is the explicit upload path. It:

1. Accepts only a version-1 manifest with a constrained namespace ID, unique object IDs, and SHA-256 digests.
2. Verifies each local ZIP against the manifest before upload.
3. Writes only beneath `dii-state-authority-backups/<namespaceId>/`.
4. Supplies `ObjectLockMode=COMPLIANCE` and a per-object retain-until date (30 days by default) on every `PutObject`.
5. Reads each object back with `HeadObject` and fails unless COMPLIANCE mode, retention date, AES256 encryption, object length, and SHA-256 metadata all match.

Run from `apps/identity-core` after an independently authorized export has produced its manifest and ZIPs:

```sh
DII_BACKUP_RETENTION_DAYS=30 npm run backup:upload -- /secure/path/manifest.json /secure/path/archive
```

The executing identity needs narrowly scoped `s3:PutObject` and `s3:PutObjectRetention` for the dedicated prefix and `s3:HeadObject`/read access needed for verification. Do not grant these permissions by widening the shared DII/MTS EC2 instance role. Use an already-approved DII-only execution identity; no new identity or infrastructure has been provisioned here.


## Read-only SQLite recovery qualification contract

`apps/identity-core/src/dii-state-authority-recovery-contract.mjs` adds a read-only database qualification function with automated tests. It checks SQLite integrity, required DII tables, exact tenant binding, contiguous audit sequence and proof-field shape, Merkle tree-size agreement, persisted state JSON, and idempotency records. The test suite includes valid-fixture, wrong-tenant, Merkle discontinuity, and malformed-state rejection cases.

This is a validation layer for a future isolated restore runner. It does not export a Durable Object, authenticate a restore request, import SQLite, verify cryptographic signatures with the production signer, or compare the restored checkpoint to the independent witness. It must not be represented as a completed restore or production recovery mechanism. CI must pass on the current PR head before this code is considered qualified.

## Restore qualification — still blocked

The archive verifier checks manifest structure, SHA-256, ZIP integrity, `main.sqlite`, and `BOOKMARK.txt`. That is archive integrity, not a restore.

The current `DiiTenantState` Durable Object implementation exposes application operations but has no supported, authenticated SQLite import/restore operation. A raw `main.sqlite` file cannot safely be copied into a live Durable Object through the existing application API. Do not attempt a production overwrite, DO deletion/recreation, or an improvised SQL import.

Before recovery can pass, implement and review a versioned, authenticated restore mechanism that:
- imports only into a reserved isolated test namespace/object;
- validates schema version, tenant binding, audit sequence continuity, Merkle state, signed checkpoint and witness monotonicity;
- refuses rollback below the independently witnessed checkpoint;
- verifies post-restore reads and audit receipt signatures against pre-export expected values;
- emits a machine-readable restore report and never targets production by default.

Then export a real test-state snapshot, upload it with the per-object COMPLIANCE uploader, download it, verify the retention metadata and digest, execute the isolated import, and compare restored state and audit proofs with the pre-export fixture.

## Isolation, cost and release controls

- Do not change the shared MTS/MIS resources, shared Worker, or production tenant state.
- No new AWS/Cloudflare resources, public IPs, routes, subscriptions, or recurring services are authorized by this track.
- A witness on the existing DII EC2 host is not independent of the AWS account, EC2 host, or AWS control plane.
- DII remains fail-closed for audited production mutations until signer/witness qualification and a successful isolated restore/import test are evidenced.
- Do not describe the archive as immutable or recovery-ready until at least one real backup object has verified per-object COMPLIANCE retention and a real isolated restore has passed.
