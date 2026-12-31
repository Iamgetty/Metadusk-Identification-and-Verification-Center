# MAS–DII production authorization trust profile

**Status: trust CA and workload certificates issued offline on 2026-12-31; not installed in either runtime and not production-qualified.** This profile records the actual certificate issuance and the remaining activation sequence. It does not claim a live mTLS connection or deployed MAS/DII authentication runtime.

The root private key is encrypted and retained outside AWS, Cloudflare, GitHub, and application runtimes. Only the root certificate is a trust anchor. The workload private keys must be delivered independently into their owning runtime's protected secret boundary; never commit them or place them in container images.

## Issued private trust hierarchy

- Root: `Metadusk MAS-DII Offline Root CA 2026`; RSA-3072; SHA-256 fingerprint `E8:C4:97:F4:D1:5F:85:E8:13:C6:96:62:85:29:53:3C:61:8E:EA:0A:C6:3C:80:C1:FA:5C:9E:1D:32:D1:DC:56`; validity 2026-12-31 through 2036-12-28.
- DII server leaf: identity `spiffe://metadusk/dii/production`; IP SAN `10.80.1.64`; serverAuth EKU; SHA-256 fingerprint `43:0A:4F:7E:0C:7C:F8:C0:33:F5:C7:A7:18:EB:BA:81:F7:50:E4:B5:E9:3F:3A:EF:87:62:F5:C5:80:A3:3C:C7`; expires 2028-02-01.
- MAS client leaf: identity `spiffe://metadusk/mas/production`; clientAuth EKU; SHA-256 fingerprint `D1:24:D9:EA:22:98:AD:B0:5B:B2:92:A6:B6:8A:FE:EC:AD:FA:C3:7B:EB:52:D2:54:D1:98:79:66:35:FC:D7:43`; expires 2028-02-01.

Both leaf chains passed OpenSSL verification against the issued root with their respective TLS purposes. The root private key is encrypted with AES-256-CBC and is not included in the service secret payloads. The encrypted offline root archive and its separately delivered passphrase are held by the operator; keep them in separate secure locations. The root must remain offline.

## Runtime custody and installation

- DII runtime receives only its server leaf certificate/private key, root CA certificate, and the approved MAS client trust identity.
- MAS runtime receives only its client leaf certificate/private key, root CA certificate, and expected DII server identity.
- Never copy the root private key to either service, AWS Secrets Manager, SSM, GitHub, Cloudflare, or an application host.
- Never place private keys in source control, CI artifacts, container layers, logs, or general-purpose deployment bundles.
- Restrict secret reads to the exact DII and MAS production runtime roles respectively. The DII and MAS runtime roles must not read each other's private key.
- Rotate leaf certificates before expiry. Rotation requires overlapping trust, live mTLS verification, and revocation of the old leaf only after successful cutover. Root rotation is a separate offline ceremony.
- Revocation must be enforced by the trust provider using an explicit active-certificate/fingerprint allowlist and denylist; TLS chain validation alone is not the complete workload authorization decision.

**Installation status:** certificate issuance is complete. Runtime secret installation, role-scoped secret access, provider-module configuration, and live handshake are not yet verified. Do not enable either listener until these steps are complete.

## Protocol and authorization requirements

- HTTP message signatures: RFC 9421, Ed25519.
- Content digest: RFC 9530 SHA-256 over exact raw request/response bytes.
- Request signature freshness and authorization-decision validity must use the approved explicit policies; no permissive defaults.
- Request replay and all DII first-party identity, organisation, client/resource, subject-link, policy, and replay state must use the DII State Authority durable tenant-scoped composition. DII remains database-free; do not add PostgreSQL or process-local fallback.
- MAS owns its authentication credentials, MFA, sessions, refresh tokens, and access-token signing keys. DII receives only the service credentials and public verification material required for the private MAS–DII channel.
- TLS 1.2 minimum, genuine mutual certificate authentication, exact SPIFFE peer identity checks, no forwarded-header identity.

## Listener and network requirements

- Dedicated DII internal HTTPS listeners on 8790–8791, bound only to the DII private address.
- Private reachability only from the MAS production security group and approved workload identity.
- No public listener, public hostname, browser-facing route, wildcard ingress, or forwarded client-certificate header.
- Keep the MAS and DII VPCs isolated from MTS. Do not alter MTS networking.

## Remaining activation sequence

1. Install each leaf key/certificate bundle into its owning production secret boundary, with role-scoped read permissions. The private keys are not committed to this repository.
2. Install the root CA certificate as the trust anchor and configure exact peer identity/fingerprint allowlists.
3. Implement and install the DII registration and authorization trust-provider modules using the already-approved MAS request public key and DII KMS response signer.
4. Deploy the MAS authentication runtime into the dedicated MAS VPC and configure its DII mTLS client identity.
5. Configure and deploy the already-published immutable DII image; do not rebuild or republish it for this trust setup.
6. Verify live TLS handshakes in both directions, RFC 9421 request/response signatures, RFC 9530 digests, tenant binding, durable replay rejection, expiry, denial, revocation, and rotation behavior.
7. Only then enable the private listeners and verify the public DII discovery/health endpoints and MAS authentication flows.

The DII public browser edge must not proxy client-certificate headers as proof of peer identity. The MAS-to-DII service calls must use the private network and genuine TLS client certificates.

## Post-launch review

AWS/Cloudflare billing reconciliation and independent operational/security assessments remain post-launch review activities, not activation gates.
