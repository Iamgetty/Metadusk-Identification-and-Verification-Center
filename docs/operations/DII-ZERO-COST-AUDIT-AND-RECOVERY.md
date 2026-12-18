# DII zero-additional-infrastructure audit and recovery track

## Current verified baseline

- The deployed `metadusk-dii-state-authority` Worker is live and its `DiiTenantState` Durable Object binding is present.
- The Worker is reached by the existing `metadusk-identity` service binding and calls the separate `metadusk-dii-signer` Worker.
- The DII EC2 instance already exists in `eu-north-1` and its SSM agent was Online during the read-only check.
- The existing S3 bucket `metadusk-dii-kms-signer-artifacts-661406600284-eu-north-1` uses AES256 encryption and expires objects after 30 days. It has no bucket versioning or Object Lock.
- The current DII EC2 instance profile has SSM, ECR-pull, and narrowly scoped secret-read policies only; it has no S3 backup write/read policy and no Cloudflare Durable Object backup-export API credential. No backup upload or export was attempted.
- Therefore the existing bucket can hold short-lived integrity-checked exports, but it is not immutable storage and must not be represented as a compliant audit archive or disaster-recovery vault.

## Zero-additional-infrastructure implementation

1. Reuse the existing DII EC2 host only for a DII-owned witness process if capacity, IAM scope, and routing checks pass. Do not modify the signer Lambda/Worker or reuse its signing role.
2. Give the witness a dedicated Ed25519 keypair and append-only, hash-chained checkpoint journal. The witness stores checkpoint metadata and proof material only; never identity records, credentials, raw audit events, or personal data.
3. Keep the witness API private to the DII service path. No public listener, new public IPv4 address, new load balancer, or MTS/MIS integration.
4. Use the existing S3 bucket only for encrypted-by-default, 30-day recovery snapshots after confirming the DII runtime role has narrowly scoped write/read access. Verify uploaded bytes by downloading and comparing SHA-256.
5. Keep backup exports manual and owner-triggered until the export credential, least-privilege role, and recovery procedure have been verified. Never place Cloudflare API tokens or AWS credentials in source or workflow logs.
6. Run restore qualification only against an isolated test namespace/tenant. Production restore is prohibited without a separate explicit approval and a monotonic audit-checkpoint check.

## Evidence and limitations

- `apps/identity-core/scripts/verify-dii-state-authority-backup.mjs` validates a downloaded export manifest, archive digest, ZIP integrity, required SQLite file, and Cloudflare recovery bookmark.
- This validator proves archive integrity only. It does not prove that Cloudflare can import the archive or that a full restore succeeds.
- A witness hosted on the existing DII EC2 host is independent of the Cloudflare provider failure domain, but not independent of the DII AWS account, EC2 host, or AWS control plane. It is a cost-free transitional witness, not the full two-provider independent-witness design in the ADR.
- The existing S3 lifecycle deletes objects after 30 days and Object Lock/versioning are absent. Do not claim immutable retention.
- No new AWS/Cloudflare resources, subscriptions, routes, public IPs, or recurring services are authorized by this track.

## Release gate

DII remains fail-closed for audited production mutations until the witness is connected and its monotonic checkpoint contract is tested, and until an actual isolated restore/import test succeeds. A green archive checksum is not a restore test.
