# DII → MAS lifecycle delivery

The one-shot command `npm run lifecycle:dispatch` claims pending lifecycle events from the existing DII State Authority outbox, sends them to the MAS internal lifecycle endpoint, and acknowledges the State Authority lease only after MAS returns a matching durable acknowledgement.

It does not create a local queue, database, timer, retry store, certificate, or signing key. Run it as an externally scheduled one-shot job only after the DII and MAS trust inputs have been provisioned and approved.

## Required DII configuration

- `AWS_REGION=eu-north-1`
- Existing DII State Authority settings: `IDENTITY_DII_STATE_AUTHORITY_URL`, `IDENTITY_DII_STATE_AUTHORITY_TOKEN`, `IDENTITY_DII_STATE_AUTHORITY_TENANT_ID`, and `IDENTITY_MAS_AUTHORITY_ID`.
- `DII_MAS_LIFECYCLE_ENDPOINT`: exact HTTPS URL ending in `/v1/internal/dii/identity-lifecycle`.
- `DII_MAS_LIFECYCLE_AUTHORITY`: exact hostname in that URL.
- `DII_MAS_LIFECYCLE_REQUEST_KMS_KEY_ID`: a dedicated enabled Ed25519 KMS SIGN_VERIFY key. It must not be the existing DII response-signing key.
- `DII_MAS_LIFECYCLE_KMS_WEB_IDENTITY_ROLE_ARN`: `arn:aws:iam::661406600284:role/MetaduskDIIMASLifecycleSigningRole`, a dedicated DII OIDC role trusted only for the first-party DII workload subject and permitted to sign only with this lifecycle request key; do not use the generic first-party identity signer role or EC2 instance profile.
- `DII_MAS_LIFECYCLE_REQUEST_KEY_ID`: key identifier used in RFC 9421 and configured identically in MAS.
- `DII_MAS_LIFECYCLE_CLIENT_CERTIFICATE_FILE` and `DII_MAS_LIFECYCLE_CLIENT_PRIVATE_KEY_FILE`: dedicated DII client certificate and owner-only private-key file. The certificate must carry `URI:spiffe://metadusk/dii/production`.
- `DII_MAS_LIFECYCLE_CLIENT_CERT_SHA256`: SHA-256 fingerprint of that exact client certificate.
- `IDENTITY_MAS_LIFECYCLE_WORKER_ID`, `IDENTITY_MAS_LIFECYCLE_LEASE_SECONDS` (10–300), and `IDENTITY_MAS_LIFECYCLE_BATCH_LIMIT` (1–25).

Run `npm run lifecycle:trust-info` to print the public request key PEM, request key ID, client-certificate fingerprint, authority, and endpoint. The command exports no private key or secret. Store the public key as a normal SSM String at the MAS-configured lifecycle request public-key parameter path. Do not store the private key in SSM or in this repository.

## Matching MAS / Cloudflare trust

Before enabling MAS ingress, all three fingerprint values must match exactly:

1. DII `DII_MAS_LIFECYCLE_CLIENT_CERT_SHA256`
2. MAS `MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256`
3. Cloudflare Worker `DII_MTLS_CLIENT_CERT_SHA256`

The DII request key ID must match `MAS_DII_LIFECYCLE_REQUEST_KEY_ID`; the DII public key PEM must be stored at `MAS_DII_LIFECYCLE_REQUEST_PUBLIC_KEY_PARAMETER`; and the authority must match `MAS_DII_LIFECYCLE_AUTHORITY`.

The MAS ingress remains disabled by default until its complete trust configuration is explicitly supplied. Missing or partial trust inputs fail closed. This source change does not create the KMS key, issue the certificate, write SSM parameters, configure Cloudflare mTLS, update a stack, or schedule the command.

## Delivery semantics

Every HTTP attempt receives a fresh signed correlation ID. The request signs the method, authority, path, content type, exact raw-body digest, and correlation ID. MAS rejects an exact correlation replay; a retried outbox event is delivered with a new correlation ID and is deduplicated by its durable event receipt. The DII State Authority lease is completed only after MAS acknowledges the exact event ID with `applied`, `duplicate`, or `stale`.
