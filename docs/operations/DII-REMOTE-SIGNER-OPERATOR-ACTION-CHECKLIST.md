# DII KMS-backed remote signer — operator action checklist

**Status (2026-12-30):** AWS KMS signer API is deployed and its synthetic smoke test passed. Cloudflare signer KMS-proxy source is merged in PR #618 (`e665e98274a86f564c222f53326b1791681eefdd`) with 30/30 checks successful; the production image publisher was skipped as expected. The live Cloudflare signer remains on its pre-cutover deployment and still calls the legacy canary. No Worker deployment has occurred.  
**Scope:** DII token signing only. MAS–DII HTTP message signatures are a separate, unqualified path.  
**Do not:** deploy without explicit owner approval; change MTS, the shared metadusk-identity gateway, customer databases, keys, secrets or traffic. Strict USD 0.00 cost evidence is a post-launch review item, not a DII launch blocker.

## 1. Current implementation

- DII PR #372 merged the dedicated Worker KMS proxy, strict AWS KMS provider validation and independent Ed25519 signature verification.
- The AWS KMS signer endpoint passed endpoint, health, key-discovery, synthetic-signature and independent verification smoke tests.
- DII PR #373 made the AWS KMS API deployment workflow manual-only (`.github/workflows/dii-kms-signer-deploy.yml`). That workflow deploys the AWS API only; it does not deploy the Cloudflare Worker.
- PR #618 merged the Cloudflare KMS proxy source and private Worker config. Its source config is now KMS-only, has no `DII_NATIVE_SIGNER` binding, disables `workers.dev`, and rejects redirects.
- The live Cloudflare Worker remains on its prior version: Cloudflare inventory still shows `DII_NATIVE_SIGNER` bound to `metadusk-dii-signer-canary` and `workers.dev` enabled. The new `DII_KMS_SIGNER_URL` source configuration is not yet deployed. The canary is still an active dependency and is not safe to delete.

## 2. Mandatory owner gates

Before any Worker deployment, confirm:
- explicit DII-only deployment approval;
- approved active/next KMS key IDs, tenant/namespace/purpose mapping and rotation plan;
- DII backend public-only key set matches the KMS public-key set;
- DII-only rollback plan and maintenance window.

If any item is unknown, stop. Do not use free-tier labels, credits, trials or assumed allowances as zero-cost evidence.

## 3. Configuration to verify

The reviewed Wrangler configuration is apps/identity-core/wrangler.dii-signer.toml.

Expected dedicated Worker configuration:
- DII_KMS_SIGNER_URL points to the approved AWS KMS signer API endpoint.
- DII_KMS_SIGNER_AUTHORIZATION exists as a Worker secret binding (check the name only).
- No DII_NATIVE_SIGNER service binding.
- No private JWK signing material on the dedicated Worker.
- State Authority caller secret is `DII_SIGNER_SHARED_SECRET`; the signer accepts the matching value through `DII_STATE_AUTHORITY_SHARED_SECRET`, `MDI_SIGNER_SHARED_SECRET` or the isolated signer credential. Verify equality without exposing values.
- Qualification and KMS authorization secrets remain under the approved secret-management process.
- Legacy native signer and Worker-held JWK bindings remain until cutover verification; do not delete them early.

Expected DII backend configuration:
- IDENTITY_SIGNER_URL points only to the dedicated metadusk-dii-signer Worker.
- IDENTITY_SIGNER_SHARED_SECRET matches the approved inbound Worker secret.
- IDENTITY_SIGNING_PUBLIC_KEYS_JSON contains only the public KMS key set.
- No private key or raw secret is present in the backend environment.

## 4. Cloudflare cutover boundary

There is currently no dedicated GitHub Actions workflow for deploying the existing production `metadusk-dii-signer` Worker. The AWS workflow above is not a substitute. The approved source config is `apps/identity-core/wrangler.dii-signer.toml`; it must be deployed only through a separately approved, auditable Cloudflare deployment action. The live secret-name inventory was read on 2026-12-30. State Authority has `DII_SIGNER_SHARED_SECRET`; signer has `DII_STATE_AUTHORITY_SHARED_SECRET`, `MDI_SIGNER_SHARED_SECRET`, `DII_ISOLATED_SIGNER_SHARED_SECRET`, `DII_QUALIFICATION_SHARED_SECRET`, `DII_ISOLATED_QUALIFICATION_SHARED_SECRET`, and `DII_KMS_SIGNER_AUTHORIZATION`. The signer also retains legacy `DII_NATIVE_SIGNER_AUTHORIZATION`, `MDI_SIGNING_KEYS_JSON` and `IDENTITY_SIGNING_PUBLIC_KEYS_JSON` bindings. The source contract sends `DII_SIGNER_SHARED_SECRET` in `x-mdi-signer-authorization`; the signer accepts it only if its value equals one of its configured inbound signer secrets. Names are present, but secret-value equality has not been verified and values were not accessed. Keep legacy bindings until the live KMS cutover is verified; do not infer equality, rotate, copy or delete values without owner approval.

## 5. Deployment sequence — only after approval

1. Confirm the AWS KMS signer health and key set. The health endpoint is metadata-only; /sign performs a KMS operation and may incur a request charge.
2. Deploy only the dedicated Worker using the pinned Wrangler version and reviewed config:
   npx --yes wrangler@4.171.1 deploy --config apps/identity-core/wrangler.dii-signer.toml
3. Verify live Worker settings show DII_KMS_SIGNER_URL and no DII_NATIVE_SIGNER service binding.
4. Verify authenticated health returns provider aws-kms and the expected key IDs.
5. Verify the returned public-key set against the independently trusted KMS key registry.
6. Run one synthetic signing request and verify the signature independently.
7. Configure the DII staging backend with the matching public-only key set and dedicated Worker URL.
8. Restart only the approved DII staging service; never restart MTS or the shared gateway.
9. Run a synthetic DII token issuance/verification round trip and tamper-rejection check.
10. Record only non-secret key IDs, timestamps, revision IDs, HTTP statuses and test summaries.

## 6. Failure behavior

- Missing URL or authorization, wrong provider, key-set mismatch, signature failure or upstream error must fail closed.
- No automatic fallback to the legacy Cloudflare private-JWK canary is permitted.
- Do not delete the old canary or its secrets as part of this change; retirement requires a separate review and approval.
- If the KMS route fails after an approved deployment, stop DII token issuance and use only the separately approved rollback plan. Do not change MTS, DNS, shared gateway bindings or production traffic without approval.

## 7. Qualification boundary

A successful KMS signer smoke test qualifies only the standalone AWS KMS token-signing endpoint. It does not qualify:
- the deployed Cloudflare-to-KMS route until the Worker is deployed and tested;
- MAS–DII RFC 9421 request/response signatures or mTLS;
- MAS tenant-binding or subject-link evidence;
- the eight DII launch profiles;
- TradeMate customer-owned database isolation;
- strict USD 0.00 billing.

No deployment or production action is authorized by this checklist.
