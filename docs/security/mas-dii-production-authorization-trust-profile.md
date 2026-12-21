# MAS–DII production authorization trust profile

Status: initial operator profile and partial provisioning. This document does not declare the transport activated or production-ready.

## Approved initial protocol limits

The following conservative initial values are selected for the first controlled integration qualification. They must be monitored and may be tightened after interoperability and clock measurements; they must not be silently widened.

- HTTP message signatures: RFC 9421, Ed25519 only.
- Content digest: RFC 9530 SHA-256 over the exact raw request/response body.
- Signature creation time: no more than 60 seconds old and no more than 5 seconds in the future.
- Signature expiry: mandatory, later than creation, and no more than 60 seconds after creation.
- Parser clock tolerance: forward 5 seconds; delayed-message tolerance 60 seconds.
- DII decision validity window: 30 seconds.
- Request body ceiling: 16 KiB (enforced by the listener).
- Replay: durable PostgreSQL marker; never fall back to process memory.
- TLS: TLS 1.2 minimum, mutual certificate authentication, no forwarded-header identity.

These values are deliberately short because this is a synchronous service-to-service authorization exchange, not a user session or access token.

## Certificate profile to provision

- Private service CA dedicated to MAS–DII production authorization; do not reuse staging or general DII identity-signing material.
- Root CA private key offline; issue leaf certificates through a controlled intermediate.
- MAS client leaf: 90-day validity, rotate at day 60, maximum 14-day overlap; clientAuth EKU and exact MAS production URI SAN.
- DII server leaf: 90-day validity, rotate at day 60, maximum 14-day overlap; serverAuth EKU and exact internal DII authority SAN.
- No wildcard SANs, public listener, or forwarded-header peer identity.
- Revoke compromised or retired client certificates immediately and remove their peer registration.

Certificate issuance and installation remain pending until both actual production runtime locations and the MAS workload identity are established. Do not create a certificate whose SAN or private-key destination is guessed.

## MAS request-signing key and DII response-signing key

MAS owns its Ed25519 request-signing private key. DII receives only the corresponding public key, registered to the exact MAS production peer and tenant. No DII private key is shared with MAS.

DII response signing uses a separate AWS KMS Ed25519 key. It is not shared with first-party identity signing, staging, the tunnel, or the state-authority workers.

### Provisioned DII response key

- AWS region: eu-north-1
- KMS alias: alias/metadusk-dii-mas-auth-response-active
- Stable RFC 9421 response signature key ID: dii-mas-response-ed25519-v1
- Key spec: ECC_NIST_EDWARDS25519 <!-- gitleaks:allow: public AWS enum, not secret -->
- Signing algorithm: ED25519_SHA_512
- Runtime role: MetaduskDIIProductionRuntimeRole
- Runtime IAM policy: DIIProductionMasAuthorizationResponseSigning
- Public metadata is published as non-secret SSM String parameters:
  - /metadusk/dii/production/mas-authorization/response-key-id
  - /metadusk/dii/production/mas-authorization/response-kms-key-id
  - /metadusk/dii/production/mas-authorization/response-key-algorithm
  - /metadusk/dii/production/mas-authorization/response-public-key-der-base64

The runtime role policy is restricted to this key and the Ed25519 signing algorithm, plus read access to the DII response-key metadata and MAS public request-key metadata parameters. A fresh KMS signature was verified locally against the returned DER public key using Ed25519.

Rotation policy: publish a next public key before activation, allow at most 14 days of overlap, switch the active alias only after verifier registration and qualification, then disable the retired key. On suspected compromise, revoke trust immediately rather than waiting for the normal rotation window.

## Listener and network profile

- Dedicated HTTPS listener only; port 9443.
- Bind only to the DII production workload's private interface; no public IPv4/IPv6 listener.
- Security group ingress must name only the verified MAS workload security group or a narrow, explicitly approved private source. Never use 0.0.0.0/0 or ::/0 ingress.
- Keep the existing deny-by-default posture and Cloudflare Tunnel egress-only policy unless the final topology requires a separately reviewed private path.
- No Cloudflare public hostname or browser-facing route for this listener.

The dedicated DII production VPC currently has private subnets but no EC2 instance. The DII EC2 instance currently visible in AWS is attached to the older 10.80.0.0/16 VPC, not the dedicated 10.82.0.0/16 production VPC. Therefore no listener address, security-group attachment, or ingress route has been configured. Do not route production MAS traffic to the older host as a shortcut.

## Outstanding activation requirements

1. MAS production runtime and its approved workload identity must exist before issuing or installing its client private key/certificate.
2. The MAS request-signing public key must be registered against the exact MAS peer and tenant in DII's trust provider.
3. DII server certificate, client CA bundle, and private-key loading path must be installed on the actual production DII host.
4. The operator trust-provider module must resolve the KMS response signer and enforce the profile above.
5. The production DII workload must be placed in the dedicated production VPC, or an explicitly approved equivalent private topology must be documented and qualified.
6. End-to-end mTLS, signature, digest, replay, expiry, denial, key rotation and failure-mode tests must pass before setting IDENTITY_MAS_AUTHORIZATION_ENABLED=true.

The MAS and DII KMS signing keys and their public SSM metadata have been provisioned. No certificate authority, client certificate, DII server certificate, listener ingress rule, public route, DNS record, deployment or activation has been created.


### Provisioned MAS request key (public registration material)

- AWS region: eu-north-1
- KMS alias: alias/metadusk-mas-dii-auth-request-active
- Stable RFC 9421 request signature key ID: mas-dii-request-ed25519-v1
- Key spec: ECC_NIST_EDWARDS25519 <!-- gitleaks:allow: public AWS enum, not secret -->
- Signing algorithm: ED25519_SHA_512
- Least-privilege policy prepared for the future MAS runtime role: MetaduskMASDiiAuthorizationRequestSigning
- The policy is not attached because no MAS production workload role or runtime exists in the account yet.
- Public key metadata is published in SSM:
  - /metadusk/mas/production/dii-authorization/request-key-id
  - /metadusk/mas/production/dii-authorization/request-kms-key-id
  - /metadusk/mas/production/dii-authorization/request-key-algorithm
  - /metadusk/mas/production/dii-authorization/request-public-key-der-base64
  - /metadusk/mas/production/dii-authorization/request-public-key-pem

The MAS request key is separate from the DII response-signing key. A fresh KMS request-signature was independently verified against the returned DER public key. The MAS private key never leaves KMS. DII trust registration is still pending the actual MAS production peer ID, tenant binding, client certificate SAN/fingerprint and approved runtime deployment.
