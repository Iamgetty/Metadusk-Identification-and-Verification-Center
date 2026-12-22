# MAS–DII production authorization trust profile

**Status: proposal only — not approved, provisioned, or production-qualified.**

This document records a provider-neutral qualification target for the optional MAS→DII authorization listener. It does not assert that certificates, keys, AWS resources, Cloudflare routes, private network paths, or billing arrangements exist. Cost verification and billing reconciliation are post-launch review activities, not activation gates. No paid service, trial, credit, free-tier allowance, or fallback is assumed; actual billing remains subject to independent post-launch evidence.

## Protocol requirements — pending joint approval

The following are proposed qualification parameters, not production settings:

- HTTP message signatures: RFC 9421, Ed25519 only.
- Content digest: RFC 9530 SHA-256 over exact raw request/response bytes.
- Signature creation and expiry: mandatory; bounded age and lifetime must be jointly approved from measured clock behavior.
- Clock tolerance and decision validity: explicit, independently approved values; no silent defaults.
- Request body ceiling: explicit and enforced before parsing.
- Replay: durable PostgreSQL marker; no process-memory fallback.
- Transport: TLS 1.2 minimum and mutual certificate authentication; no forwarded-header identity.

Do not activate the listener until the MAS and DII owners approve the same versioned trust profile and its freshness/replay semantics.

## Certificate and workload identity requirements

- A dedicated private service CA for MAS–DII authorization; do not reuse staging or general identity-signing material.
- MAS and DII workload identities must be independently verifiable and bound to exact peer identities.
- Certificates must use exact service URI SANs and appropriate client/server EKUs.
- Private keys must remain in their owning service's approved custody boundary.
- Certificate issuance, installation, trust registration, rotation, and revocation procedures must be documented and tested before activation.

No certificate, CA, key, SAN, private-key destination, or workload identity is assumed to exist.

## Request and response signing

MAS owns its Ed25519 request-signing private key. DII receives only an independently verified public key associated with the exact MAS peer and approved tenant/authority.

DII response signing requires a separately approved signer provider. The implementation must support a provider-neutral trust interface; it must not assume AWS KMS, SSM, a paid signing service, or an already-provisioned key. Provider security, custody, and availability must be qualified before activation. Billing and cost evidence are recorded in the post-launch review, not used as activation gates. No signer is provisioned or selected by this document.

## Listener and network requirements

- Dedicated HTTPS listener, with port and private bind address explicitly configured.
- Private reachability only from the independently verified MAS workload identity/network boundary.
- No public listener, wildcard ingress, public hostname, browser-facing route, or forwarded-header peer identity.
- Any network path must be separately reviewed for security before creation.
- The feature remains disabled unless the operator explicitly enables it after all security and trust gates pass.

No AWS security group, VPC, instance, tunnel, Cloudflare route, DNS record, ingress rule, or deployment is created or approved here.

## Outstanding activation requirements

1. MAS production workload identity and DII production runtime locations must be independently established.
2. MAS request-signing public key and peer identity must be verified against the approved tenant/authority.
3. DII server certificate, client CA bundle, and protected key-loading path must be independently provisioned and tested.
4. A response signer must be selected only after provider security, custody, and availability qualification.
5. Durable PostgreSQL replay and all subject/client/tenant authority registries must pass live health and integration checks.
6. Tenant binding and subject-link evidence verifiers must use real, independently verifiable trust sources with health/freshness checks.
7. End-to-end mTLS, signature, digest, replay, expiry, denial, key rotation, revocation, concurrency, and outage tests must pass.

Until every security and trust requirement is met and separately approved, keep `IDENTITY_MAS_AUTHORIZATION_ENABLED` unset. CI success alone is not production qualification.

## Post-launch review

After launch, independently reconcile AWS and Cloudflare billing, verify actual usage and charges, and document cost optimizations. This review does not block launch.
