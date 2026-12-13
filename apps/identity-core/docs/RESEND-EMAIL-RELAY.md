# DII transactional email — Resend relay

## Architecture

DII sends email-verification and password-reset messages through the existing restricted egress path:

1. The DII identity process creates a 60-second ES384 assertion bound to the requested email purpose.
2. The DII container has no direct internet egress. It reaches an internal-only sidecar on the private network; that sidecar exposes only fixed `/send`, `/health`, `/health/provider` and `/access/certs` routes to the required Cloudflare endpoints, plus a local `/live` liveness route.
3. The Worker verifies the assertion against DII's public JWKS and accepts only verification/reset purposes.
4. The Worker calls the fixed Resend endpoint `https://api.resend.com/emails`.
5. The Resend API key exists only as the Cloudflare Worker secret `RESEND_API_KEY`. It is not injected into DII, the EC2 host environment, Git, or the egress sidecar.

The sender is configured through the non-secret Worker variable `DII_EMAIL_FROM` and must use the exact display-name format `Metadusk Identity <address@verified-domain>`. The Worker fails closed if this sender is missing or malformed. It does not hardcode a TradeMate address or a Resend test sender, and it does not impose a fixed test-recipient allowlist; recipient authorization comes from the short-lived DII-signed assertion and the approved DII account-security workflow. DII derives a stable idempotency key from the purpose, normalized recipient and one-time token; only the SHA-256 digest is sent to Resend. Production delivery still requires verified sender-domain evidence and explicit release approval.

## DII workload OIDC host and Access boundary

The AWS workload OIDC issuer and JWKS must use the existing shared Metadusk Worker:

- Issuer: `https://metadusk-identity.metadusk.workers.dev/aws-email-oidc`
- Discovery: `https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/.well-known/openid-configuration`
- JWKS: `https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/jwks`
- Token endpoint: `https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/token`

Protect only the token path with a Cloudflare Access self-hosted application and a Service Auth policy for the approved DII workload caller. Do not protect the DII root or the `/mts/` path. The edge Worker must preserve the `Cf-Access-Jwt-Assertion` header when forwarding the token request to DII. The DII workload issuer validates the RS256 signature, exact team issuer and application audience, canonical JWT encoding, subject, issued-at, expiry and optional not-before claims before issuing its short-lived AWS OIDC token. It rejects missing subject/issued-at claims, malformed signatures and unexpected JWT header fields.

The Cloudflare Access application and its audience must be created/configured before setting `IDENTITY_AWS_WORKLOAD_ACCESS_AUD`. DII validates the `Cf-Access-Jwt-Assertion` RS256 signature against the Cloudflare Access team signing keys at `https://lucky-hall-c3f1.cloudflareaccess.com/cdn-cgi/access/certs`, selects the key by JWT `kid`, checks the exact team issuer and application audience, and enforces subject, issued-at, expiry and not-before claims. The private signing-key file is opened without following symlinks, must be owned by the service user with mode 0400 or 0600, and is bounded to 16 KiB; the input buffer is cleared after key parsing. The signing-key set is cached briefly and refreshed on key rotation; inability to retrieve keys fails closed. Do not delete the existing tunnel hostnames or Access application until the shared-host token path, JWKS, Access denial and authorized service-token success have been verified end to end.

The relay Worker requires the non-secret variable `DII_OIDC_ISSUER` set to the exact issuer above. It fails closed if the variable is absent or names any other host.

## One-time Resend setup

1. Use the authorized Metadusk Resend account and verify the Metadusk sending domain in Resend; publish the provider-required DNS records and confirm the domain status is verified.
2. Approve the exact sender address and set the non-secret Cloudflare Worker variable `DII_EMAIL_FROM=Metadusk Identity <address@verified-metadusk-domain>`.
3. Create a restricted Resend API key with **Sending access** only.
4. In Cloudflare Workers & Pages, open Worker `metadusk-dii-email-relay` → Settings → Variables and Secrets. Set the secret name to `RESEND_API_KEY`; do not put the key in GitHub, DII environment variables, a ticket, or chat.
5. Configure the exact shared OIDC issuer variable `DII_OIDC_ISSUER` and confirm the relay validates the issuer/JWKS.
6. Deploy only through the separately approved release process. Confirm `GET /health` reports `configured: true`, `resendConfigured: true`, and `jwksAvailable: true`.
7. Confirm the authenticated `/health/provider` check returns `resendReady: true`. This confirms configuration and DII assertion verification; it does not prove a message was delivered.
8. After explicit authorization, run a synthetic end-to-end email test to an approved test mailbox, record the Resend message ID and delivery result, and verify the sender domain is used. Do not use TradeMate or real customer identities as a launch prerequisite.

## Runtime configuration

The existing DII relay URL remains:

```text
IDENTITY_EMAIL_RELAY_URL=http://dii-email-egress:8080/send
```

The public Worker endpoint remains the fixed upstream used by the restricted sidecar. No new EC2, ECS/Fargate, database, or durable DII email state is introduced.

## Operational safeguards

- Never log email bodies, one-time tokens, Resend API keys, or authorization assertions.
- Keep the API key as a Cloudflare secret; rotate it in Resend and Cloudflare together.
- Keep Resend event/webhook ingestion out of scope until a signed webhook verification and privacy/retention design is approved.
- Resend's idempotency window is provider-managed; DII must continue to use the same idempotency key for retries of the same token event.
- Domain verification and a successful provider health check do not substitute for an end-to-end delivery test.
- Do not activate production email or send real user messages until the exact release artifact passes CI, the sender domain is verified, the active Worker version and bindings are confirmed, and explicit production release approval is recorded.
