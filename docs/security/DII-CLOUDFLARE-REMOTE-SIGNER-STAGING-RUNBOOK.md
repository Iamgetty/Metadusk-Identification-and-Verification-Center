# DII Cloudflare signer — AWS KMS-backed deployment runbook

**Status (2026-12-30):** AWS KMS signer API is deployed and smoke-tested. Cloudflare KMS proxy source/config merged in PR #618 (`e665e98274a86f564c222f53326b1791681eefdd`); all 30 PR checks passed and the image publisher was skipped as expected. Live Cloudflare signer still routes to the legacy canary; no Cloudflare deployment occurred. The reviewed production Wrangler config now disables its public `workers.dev` endpoint and enables redirect rejection; live Worker deployment and verification remain pending.  
**Scope:** DII token signing only. This is not the MAS–DII RFC 9421 request/response signing transport.  
**Safety:** No deployment is authorized by this document. Strict USD 0.00 cost evidence is a post-launch review item, not a DII launch blocker. No cost-zero claim is made here.

## 1. Target architecture

The intended DII token-signing path is:

1. DII backend calls the dedicated metadusk-dii-signer Cloudflare Worker.
2. The Worker authenticates the DII caller using its inbound shared-secret contract.
3. The Worker calls the existing AWS KMS signer API over HTTPS using DII_KMS_SIGNER_AUTHORIZATION.
4. AWS KMS signs with the active Ed25519 DII identity-signing key.
5. The Worker fetches the public key set, verifies the returned signature independently, and returns the signed result.
6. The DII backend verifies tokens against the public-only KMS key set.

The Cloudflare Worker must not hold a private signing JWK. The DII_NATIVE_SIGNER service binding and the Worker-held MDI_SIGNING_KEYS_JSON path are legacy and must not be used as a fallback. If KMS is unavailable or its provider/key metadata does not match, signing fails closed.

This path is for DII JWT/token signing. The separate MAS–DII HTTP message-signature transport, MAS request key, DII response key, mTLS peer trust and tenant/subject evidence are not qualified by the KMS token signer.

## 2. Current observed state

- The AWS KMS signer Lambda and API endpoint are deployed.
- The AWS signer workflow completed endpoint verification, KMS health, key discovery, synthetic signing and independent Ed25519 signature verification successfully.
- The AWS KMS signer health endpoint is metadata-only; the separate /sign operation performs the KMS signing request.
- DII PR #372 merged the Cloudflare KMS proxy source, signature verification and Wrangler configuration.
- DII PR #373 made `.github/workflows/dii-kms-signer-deploy.yml` manual-only for the AWS KMS API. It does not deploy the Cloudflare Worker.
- PR #618 merged the Cloudflare KMS proxy source/config. The reviewed source removes the legacy `DII_NATIVE_SIGNER` service binding, disables `workers.dev`, and uses only the AWS KMS API.
- Cloudflare live inventory still shows the deployed `metadusk-dii-signer` calling `metadusk-dii-signer-canary` and `workers.dev` enabled. The KMS URL config is not live yet. Do not mistake merged source for deployed configuration.
- No dedicated GitHub Actions deployment workflow currently exists for the existing production Cloudflare signer. Do not use the AWS API deployment workflow as if it performed this Worker cutover.
- The deployed canary Worker remains present. Do not delete it or rotate its secrets as part of this runbook.

## 3. Required configuration

The reviewed Wrangler file is apps/identity-core/wrangler.dii-signer.toml. It sets:

- DII_KMS_SIGNER_URL to the dedicated HTTPS AWS API Gateway endpoint in eu-north-1.
- No DII_NATIVE_SIGNER service binding.
- No private JWK variable or key material.

The dedicated Worker requires the already provisioned DII_KMS_SIGNER_AUTHORIZATION secret. The Worker also retains its inbound authentication secrets:

- DII_STATE_AUTHORITY_SHARED_SECRET
- MDI_SIGNER_SHARED_SECRET
- DII_ISOLATED_SIGNER_SHARED_SECRET
- DII_QUALIFICATION_SHARED_SECRET
- DII_ISOLATED_QUALIFICATION_SHARED_SECRET

Read-only Cloudflare inventory (2026-12-30) confirmed the above secret names plus `DII_KMS_SIGNER_AUTHORIZATION`, `DII_NATIVE_SIGNER_AUTHORIZATION`, `MDI_SIGNING_KEYS_JSON`, and `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`. State Authority's `DII_SIGNER_SHARED_SECRET` is sent as `x-mdi-signer-authorization`; the signer accepts it only when the value matches one of its inbound signer secret bindings. Secret-value equality has not been verified. Secret values must never be read, printed, copied into GitHub, or placed in command arguments. Preserve legacy bindings until the KMS cutover has been independently verified and separately approved for retirement.

The DII backend must separately use:
- the dedicated metadusk-dii-signer HTTPS origin as IDENTITY_SIGNER_URL;
- the matching inbound shared secret as IDENTITY_SIGNER_SHARED_SECRET;
- a public-only IDENTITY_SIGNING_PUBLIC_KEYS_JSON containing the exact KMS key IDs and public JWKs returned by the signer.

Do not place private keys or secret values in the DII backend configuration.

## 4. Mandatory gates before any Cloudflare deployment

Do not deploy the Cloudflare Worker until all are true:

1. The owner has explicitly approved the DII-only Worker deployment.
2. The KMS key registry confirms the active and next key IDs, tenant, namespace, purpose, enabled status and rotation policy.
3. The DII backend's public-only key set matches the AWS KMS key set exactly.
4. The DII backend remote signer configuration and rollback procedure have been reviewed.
5. The deployment is limited to metadusk-dii-signer; no shared gateway, MTS, DNS, route, tunnel, database or traffic configuration is changed.

## 5. Cloudflare deployment path gap

The read-only Cloudflare secret-name inventory on 2026-12-30 confirms `DII_SIGNER_SHARED_SECRET` on State Authority and `DII_STATE_AUTHORITY_SHARED_SECRET`, `MDI_SIGNER_SHARED_SECRET`, `DII_ISOLATED_SIGNER_SHARED_SECRET`, `DII_QUALIFICATION_SHARED_SECRET`, `DII_ISOLATED_QUALIFICATION_SHARED_SECRET`, and `DII_KMS_SIGNER_AUTHORIZATION` on the signer. The State Authority sends its `DII_SIGNER_SHARED_SECRET` value in `x-mdi-signer-authorization`; the signer compares that value against its configured inbound signer secrets. Secret names exist, but equality of values has not been verified. The signer also retains legacy `DII_NATIVE_SIGNER_AUTHORIZATION`, `MDI_SIGNING_KEYS_JSON`, and `IDENTITY_SIGNING_PUBLIC_KEYS_JSON`; do not delete these until the KMS cutover is verified and a separate retirement approval is granted. Secret values were not accessed. A dedicated manual-only Worker workflow should be introduced only after the secret-value mapping can be verified through an approved non-disclosing qualification.

## 6. Approved deployment sequence — only after the gates

1. Re-check the AWS signer API health and key discovery using the existing read-only/qualification procedures. The health endpoint is metadata-only; the synthetic /sign qualification operation may incur a KMS request charge.
2. Verify DII_KMS_SIGNER_AUTHORIZATION exists by binding name only.
3. From the repository root, deploy only the dedicated Worker with the pinned Wrangler version:
   npx --yes wrangler@4.171.1 deploy --config apps/identity-core/wrangler.dii-signer.toml
4. Verify the deployed Worker settings show DII_KMS_SIGNER_URL and no DII_NATIVE_SIGNER service binding. Confirm the Worker source has no private-JWK fallback.
5. Verify authenticated GET /internal/signing/v1/health returns provider aws-kms and the expected active/verification key IDs.
6. Verify GET /internal/signing/v1/keys returns the expected public-only key set.
7. Run a synthetic POST /internal/signing/v1/sign request and verify the signature independently against the returned public JWK.
8. Configure the DII staging backend with the same public-only key set and dedicated Worker origin. Restart only the approved DII staging service during an owner-approved maintenance window.
9. Run a synthetic DII token issuance and normal verification round trip. Confirm tampered signatures are rejected and no private key is present in the Worker or DII backend.
10. Record only timestamps, revision IDs, key IDs, HTTP statuses and redacted test results.

## 7. Failure and rollback

- Missing KMS configuration, invalid provider identity, unknown key IDs, bad signatures, upstream errors or timeouts must fail closed.
- There is no automatic fallback to the old Worker-held JWK signer.
- Do not restore the legacy canary binding or private-JWK signing path without a separate security and owner decision.
- If the KMS path fails, stop DII token issuance and restore the previously approved DII runtime configuration only through an explicit rollback approval. Do not change MTS or the shared metadusk-identity gateway.
- Key rotation, revocation, secret replacement and Worker rollback each require separate owner approval.

## 8. Explicitly out of scope

This runbook does not qualify:
- MAS-to-DII RFC 9421 request/response signatures or mTLS;
- MAS tenant-binding or subject-link evidence;
- the eight DII launch profiles or their 144 checks;
- TradeMate customer-owned database isolation;
- AWS or Cloudflare USD 0.00 billing;
- production identity registration or user traffic.

No deployment, migration, key rotation, secret change, route change, MTS change or traffic change is authorized by this runbook.
