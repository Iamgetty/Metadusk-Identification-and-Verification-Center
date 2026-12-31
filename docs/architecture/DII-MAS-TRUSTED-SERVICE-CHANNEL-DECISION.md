# DII–MAS Trusted Service Channel — Decision Record

**Status:** Owner-approved for implementation; independent security review is mandatory before production use. The approved channel profile is layered mTLS plus RFC 9421 HTTP Message Signatures using Ed25519 (`ed25519`) as the sole initial HTTP signature algorithm. PKI/key custody, service identities and operational timing parameters remain explicit implementation gates.  
**Scope:** MAS-to-DII and DII-to-MAS server-to-server calls, beginning with credential-free identity registration, subject resolution, subject-reference status checks and authorization decisions.  
**Contract baseline:** MAS-owned DII–MAS logical message schema v0.1, pinned in DII at commit `65d1f29e0977c015678fc084b00aff0edf603261`.  
**Out of scope:** Public customer authentication, token issuer/JWKS profile, MAS persistence selection, DII storage-mode selection, deployment topology, cloud resource provisioning, and any MTS/TradeMate change.

## 1. Decision to make

Before either service exposes a trusted endpoint, MAS and DII must approve one service-channel profile that provides all of:

1. **Peer authentication:** the receiver can establish the calling workload's service identity, not merely that a request came through a network path.
2. **Message integrity:** the receiver can detect changes to the method, target, headers and exact payload bytes; the sender can authenticate the response as well.
3. **Audience and operation binding:** a valid MAS request for one DII operation cannot be replayed as another operation, tenant, client or service.
4. **Freshness and replay handling:** stale requests are rejected; state-changing registration retries are safe across instances and after lost responses.
5. **Key lifecycle:** explicit ownership, provisioning, rotation, overlap, revocation and incident recovery for service keys/certificates.
6. **Fail-closed operation:** unknown keys, invalid signatures, wrong audience, expired requests, malformed canonicalization, dependency failure and ambiguous state never fall back to DII-local authentication or an unauthenticated route.

The existing v0.1 JSON Schema validates message payloads only. It does not provide any of these properties and must not be treated as an authentication mechanism.

## 2. Threat model and trust assumptions

Protect against:
- An unauthenticated internet caller attempting to invoke internal identity operations.
- A compromised customer/API credential being presented as a MAS service identity.
- A network intermediary, proxy, tunnel or service mesh modifying a request or response.
- Cross-tenant/client substitution, wrong-audience use, method/path confusion and body substitution.
- Captured request replay, delayed delivery, duplicate delivery, retry after timeout and response substitution.
- Stolen, expired, revoked or rolled-over service keys.
- Parser/canonicalization differences, duplicate security headers, ambiguous JSON encodings and oversized payloads.
- MAS or DII outage, partial failure and a lost response after a committed registration.

Assumptions that still require explicit validation:
- Each service has a distinct workload identity; human users, browser sessions, Cloudflare Access end-user assertions and public API keys are not service identities.
- The network is untrusted even if traffic uses a private VPC, tunnel or private hostname.
- TLS is mandatory in every option. A private route alone is not authentication.
- Service identity is not inferred from a caller-supplied `isMas`, tenant, client or role field.
- No secret or private key is embedded in source, container image, ordinary environment variables, logs or a shared gateway.
- No new durable replay database, cache, queue, KV/DO/R2 bucket, or other fourth mandatory state authority is introduced. Replay/idempotency state must use the already selected authority for the relevant operation; where that authority is not available, the operation remains unavailable.

## 3. Candidate profiles

### Option A — Mutual TLS (mTLS) with operation-level authorization

**Mechanism:** TLS client certificates identify MAS and DII workloads. Each service validates the peer certificate chain, service identity/SAN, validity, issuer and revocation/rotation policy. The authenticated peer is then authorized for a narrow operation allowlist.

**Strengths**
- Mature, widely supported workload-to-workload authentication.
- TLS protects confidentiality and in-flight integrity on the authenticated connection.
- Strong service identity separation when each workload has its own certificate and trust policy.
- Can work independently of a particular cloud provider.

**Limitations / risks**
- TLS terminates at a proxy or gateway in many topologies. If the proxy forwards ordinary HTTP, the backend does not automatically receive end-to-end proof of the original caller or body.
- Certificate issuance, distribution, rotation, revocation and clock/expiry operations become critical dependencies.
- Does not itself define application-level idempotency, registration replay semantics, response-to-request binding or authorization-decision freshness.
- A compromised trusted proxy or over-broad certificate policy can impersonate callers unless identity forwarding is cryptographically protected.

**Required controls**
- Dedicated per-workload certificates; strict SAN/service-name validation; no wildcard service identities.
- TLS 1.2+ with a reviewed TLS 1.3 preference and approved cipher policy; disable plaintext fallback.
- Explicit certificate issuer/trust-root ownership, rotation overlap, revocation and emergency replacement.
- Authorize each authenticated service identity for specific message types and tenants/clients.
- If TLS terminates before the application, add a separately authenticated and integrity-protected proxy-to-origin assertion or use end-to-end TLS to the service.

### Option B — Signed HTTP messages over TLS

**Mechanism:** Each service signs a canonical representation of every request with a service-specific asymmetric key. The receiver verifies the signature against a trusted service-key registry. The response is independently signed and bound to the request. TLS remains mandatory.

**Strengths**
- Integrity and sender authentication can survive intermediaries when the signed components cover the exact request and response semantics.
- Cryptographic binding can include method, authority, path, content type, contract version, tenant/client context, body digest, creation/expiry time, key identifier and request correlation.
- Separates service identity from network location and can support more than one hosting environment.

**Limitations / risks**
- Canonicalization is security-critical; differences in path normalization, query handling, header duplication, JSON serialization or body decoding can create signature confusion.
- Key provisioning and trust-root distribution must be designed; the DII identity-token signing key must not be reused automatically as a service-authentication key.
- A signature alone does not prevent replay. Freshness and state-changing idempotency still need explicit semantics.
- More implementation and operational complexity than mTLS alone.

**Required controls**
- Adopt a reviewed standard for HTTP message signatures rather than inventing an ad-hoc signature format.
- Sign the exact method, authority, path/query representation, content type, contract version, body digest, tenant/client binding, creation/expiry metadata and unique request identifier.
- Reject duplicate or ambiguous security headers, unsupported canonicalization, invalid UTF-8, oversized bodies and body-digest mismatch.
- Use separate signing keys per service and environment, with explicit key IDs, validity, rotation overlap, revocation and local verification.
- Sign responses and bind them to the request identifier and request digest; verify status, body digest, audience and freshness.
- Do not treat a valid signature as authorization to every DII operation.

### Option C — Cloud-provider workload signing (for example, AWS SigV4) over TLS

**Mechanism:** The caller signs the request using a short-lived workload credential issued by the hosting cloud's workload-identity system. The receiver verifies the signature and authorizes the IAM/service principal.

**Strengths**
- Can avoid long-lived static access keys when correctly configured with workload federation and short-lived credentials.
- Provides signed request components and a mature request-authentication protocol.
- IAM policies can scope service permissions.

**Limitations / risks**
- Couples the trust channel to a specific cloud and credential issuer. This may be unsuitable if MAS and DII run in different accounts, providers or customer environments.
- Cross-account federation, audience/subject constraints, role trust and credential refresh become part of the security boundary.
- A Cloudflare Worker, tunnel or intermediary may change signed headers/host/path or complicate verification.
- IAM authorization does not replace DII's tenant/client/policy checks or the logical contract's idempotency semantics.

**Required controls**
- Short-lived federated workload credentials only; never static access keys.
- Exact role trust, audience, subject and resource policy; least privilege per operation.
- Verify the signed payload and all relevant canonical request fields at the DII origin.
- Prove the actual Cloudflare/tunnel/proxy path preserves signed request semantics before relying on it.
- Define cross-account and non-AWS operation before adopting this as the only supported channel.

## 4. Approved profile — layered mTLS plus signed messages

**Owner decision (2026-12-17): approved for implementation.** The selected profile is mTLS plus application-level signed HTTP messages, with narrow per-operation authorization. This approval authorizes implementation and test work only; independent security review remains mandatory before production use.

### Standards baseline
- **RFC  9421 — HTTP Message Signatures:** use the standardized `Signature-Input` and `Signature` fields and RFC-defined signature-base construction. Do not invent a proprietary canonicalization or signature header format. The application profile must mandate verification of required covered components and reject signatures that do not meet the profile.
- **RFC 9530 — Digest Fields:** use `Content-Digest` to bind the exact HTTP message content bytes into the HTTP Message Signature. The receiver must recompute and compare the digest against the received content; verifying only the signature over the digest field is insufficient.
- **TLS:** mandatory for every hop. HTTP Message Signatures do not replace TLS confidentiality or transport protection.

The owner approved Ed25519 (`ed25519`, RFC 9421 algorithm identifier) as the initial and only HTTP Message Signature algorithm for the MAS–DII profile on 2026-12-17. Implementations must pin this algorithm; no runtime algorithm negotiation, fallback or downgrade is permitted. Ed25519 approval applies only to RFC 9421 application-level HTTP signatures. It does not select the mTLS certificate public-key algorithm, TLS cipher suites, certificate issuer, workload identity naming, private-key custody/KMS/HSM, or certificate lifecycle. Those remain unselected. Implementations must use injected signing/verification and peer-certificate interfaces and fail closed until deployment-specific dependencies are explicitly configured; they must not create or provision keys/certificates or select cloud resources.

- mTLS authenticates the immediate workload connection and protects the channel.
- Message signatures provide integrity and sender attribution across approved intermediaries and bind the response to the request.
- DII still authorizes the authenticated MAS service identity for the specific v0.1 message type and tenant/client.
- TLS and signatures are both required; neither is a fallback for the other.
- The signing key must be a dedicated MAS service key, distinct from user-token signing and DII identity-signing keys.
- The trust registry, key custody, certificate authority, rotation process and deployment topology remain undecided. No key or certificate is to be provisioned by this record.

If the added operational cost is unacceptable, Option A may be evaluated only where end-to-end mTLS reaches the application and no untrusted intermediary can rewrite or re-originate the request. Option C should be selected only after both workload locations and cloud-account trust are confirmed.

## 5. Proposed signed-request envelope (conceptual, not an API)

The following fields describe what a future standard signature profile must bind. They are not finalized header names, schema fields or endpoint paths:

| Bound value | Security purpose |
|---|---|
| Service key identifier and authenticated service principal | Identify the signing workload and select a trusted public key |
| HTTP method and exact authority/target | Prevent method, host, path or query substitution |
| Content type and DII–MAS contract version | Prevent parser/contract confusion |
| SHA-256 digest of exact transmitted body bytes | Detect payload modification |
| Tenant ID and client ID | Bind the request to its intended security context |
| Created-at and expires-at | Bound request freshness |
| Unique request/correlation identifier | Bind request and response; support observability without logging payload secrets |
| Registration request reference, when applicable | Use the existing MAS-generated registration idempotency reference for safe retries |

A future response signature must bind at least the response status, response-body digest, contract version, request identifier, request digest, responding service identity, audience and response freshness.

Canonicalization must be specified against a published standard and tested with cross-language test vectors. Do not sign a re-serialized JSON object if the receiver verifies a different byte representation. Reject ambiguous duplicate headers and unsupported encodings.

### Subject-reference status
- The dedicated registration/subject-resolution listener also supports the narrowly scoped `dii.identity.resolve_subject_reference` operation for session and refresh validation.
- Its authorization scope is the exact tenant, MAS client and DII-issued subject reference; it does not authorize arbitrary identity lookup.
- It uses a distinct durable replay namespace, `dii.mas.subject-reference-status`, and the existing DII State Authority. No new state store is introduced.
- The operator-supplied MAS registration trust provider must explicitly authorize this operation. If its operation policy has not been updated and independently checked, the endpoint remains unavailable; no permissive default is allowed.
- DII returns only active/inactive status and, for an active result, the same subject reference. Internal identity IDs and service-identity IDs are never returned.

## 6. Replay, retry and idempotency semantics

Do not solve replay by adding a new global nonce database or hidden cache.

### Identity registration
- MAS generates a high-entropy opaque `registrationRequestRef` and sends it in the existing v0.1 credential-free request.
- DII's already selected identity authority must atomically bind that reference to the tenant/client and normalized identity-payload digest.
- Same reference + same normalized payload returns the same DII-issued references (`already_processed`); same reference + changed payload returns a generic conflict with no identity references.
- A retry after timeout is safe only if the selected identity authority proves the atomic create-or-return behavior across instances.
- If the selected authority cannot provide this guarantee, registration is unavailable; do not use a process-local map, MIS credential store, or an additional state service.

### Subject resolution and authorization
- These are read/decision operations and must not mutate identity state merely because a signed request is replayed.
- Bind the response to the request digest and identifier; include the schema's `evaluatedAt`/`expiresAt` for authorization decisions and have MAS reject expired or mismatched decisions.
- A captured request must be rejected outside the approved freshness window. Exact clock-skew allowance, request lifetime and decision lifetime must be selected in the versioned profile, not guessed here.
- If later operations require one-time semantics, their replay state must be assigned to an existing approved authority before implementation.

## 7. Failure behavior

All of the following must fail closed before identity mutation or token issuance:
- Missing, unknown, expired, revoked or wrong-environment service key/certificate.
- Wrong service identity, audience, operation, tenant or client.
- Invalid signature, body digest mismatch, malformed canonical form or duplicate security header.
- Request outside the approved freshness window or invalid response-to-request binding.
- Reused registration reference with a different normalized payload.
- MAS/DII timeout, unavailable authority, ambiguous persistence result or unverifiable response.
- Unsupported contract version or unknown message property.

Errors must be generic to callers and must not disclose whether an identity exists. Logs may contain service identity, key ID, correlation ID, operation, decision category and timing, but never credentials, bearer tokens, raw identity payloads, signatures over sensitive data, or private key material.

## 8. Key and trust lifecycle questions

Before implementation, jointly decide:
- Which service owns the trust registry and how the other service obtains authenticated, integrity-protected key metadata.
- Whether certificates are issued by an internal CA, cloud workload identity or an external managed PKI.
- Where private service keys live (for example, a dedicated KMS/HSM or workload-bound key provider) and who can invoke them.
- How key IDs, validity windows, rotation overlap, revocation, compromise response and disaster recovery work.
- Whether each environment has distinct service identities and trust roots.
- How an independent reviewer can verify configuration without seeing private key material.

No existing DII user-token key, Cloudflare Access assertion, MAS password credential, static cloud key or general application secret is automatically approved for this purpose.

## 9. Approval status and remaining gates

The owner has approved layered mTLS plus RFC 9421 HTTP Message Signatures for implementation. The following remain mandatory before production use:

- [ ] Approve concrete service identity names and per-operation authorization matrix.
- [x] Owner selected Ed25519 (`ed25519`) as the sole initial RFC 9421 HTTP signature algorithm; implementation must pin it without runtime algorithm negotiation or downgrade. Independent cryptographic/security review remains required before production.
- [ ] Approve mTLS trust roots, certificate issuance, workload binding, key/certificate custody, rotation, revocation and incident response.
- [ ] Approve freshness, clock-skew, retry and replay parameters based on the actual deployment clocks and selected identity authority.
- [ ] Confirm registration idempotency is backed by the selected DII identity authority, without a new mandatory state authority.
- [ ] Confirm deployment/proxy topology and prove the selected trust boundary end-to-end.
- [ ] Approve versioned contract changes and cross-repository conformance tests.
- [ ] Obtain independent security review before production use.

## 10. Implementation gates after approval

Only after approval:
1. Add the selected service-channel profile to both repositories as a versioned contract and cross-language test vectors.
2. Implement MAS client signing and response verification.
3. Implement DII peer authentication, request verification and response signing.
4. Add a credential-free registration service port behind the verified trust boundary; do not expose an unauthenticated route.
5. Implement atomic idempotency only through the selected DII identity authority.
6. Test wrong-service, wrong-audience, tampering, expiry, replay, duplicate delivery, lost response, key rotation, key revocation, cross-tenant and dependency-failure cases.
7. Migrate DII password/session/MFA/OAuth/OIDC ownership only as a coordinated release; do not remove password handling in isolation.
8. Re-run all six launch profiles and the existing endpoint/state authority gates.

This owner approval authorizes implementation and test work for the selected layered channel and Ed25519 HTTP signature algorithm only. It does not approve any API path, issuer, mTLS certificate algorithm or issuer, key store, cloud topology, persistence provider, deployment, secret, IAM policy or production route. No credentials/certificates may be provisioned and no production use may occur before the remaining gates and independent security review are satisfied.


## 11. RFC 9421 library candidate assessment

MAS PR #10 records `@misskey-dev/node-http-message-signatures@1.1.3` as a candidate for isolated interoperability testing only. It is not yet a runtime dependency or production approval. DII and MAS must share the same pinned implementation and cross-repository vectors only after the RFC 9421-only wrapper, Ed25519 allowlist, RFC 9530 exact-body digest checks, request/response binding and dependency review pass. The package's legacy draft API must not be used. The assessment is documented at https://github.com/Iamgetty/Metadusk-Authentication-System/pull/10. No DII runtime dependency or endpoint is added by this decision record.

## Isolated prototype status — 2026-12-17

The implementation prototype is tracked in [DII–MAS HTTP Message Signature prototype](DII-MAS-HTTP-SIGNATURE-PROTOTYPE.md). The DII branch adds a test-only verifier for MAS requests and a DII response signer that binds responses to original request components using RFC 9421 `;req`. The MAS branch adds the MAS request signer and MAS-side DII response verifier. Both sides use the pinned `ed25519` algorithm and RFC 9530 SHA-256 Content-Digest over exact raw body bytes.

The candidate library is installed only as a development/test dependency in the prototype workspace / identity-core test environment. No production Identity Core route imports it. Peer mTLS identity, trusted request target, key resolution, signature verification/signing, clock and freshness policy are injected and fail closed. Freshness numerical values remain caller-supplied and are not selected by this prototype.

The prototype does not implement replay protection or authorization. State-changing registration remains blocked until the selected identity authority supplies qualified atomic replay/idempotency semantics. No new persistence authority is introduced. Independent security review remains mandatory before production use.


## 2026-12-17 — transport-neutral orchestration prototype follow-up

The isolated implementation now includes transport-neutral MAS outbound orchestration and a DII verified-request pipeline. MAS preflights response trust providers before calling its injected transport; DII preflights response signing before invoking the application handler. DII's handler remains responsible for authorization and atomic replay/idempotency through the selected identity authority. Neither adapter creates a route, chooses an endpoint path, configures concrete mTLS PKI, selects a freshness value, or adds replay storage. The implementation and exact-head CI evidence are tracked in [the HTTP Message Signature prototype record](DII-MAS-HTTP-SIGNATURE-PROTOTYPE.md) and the unified consolidation ledger.
