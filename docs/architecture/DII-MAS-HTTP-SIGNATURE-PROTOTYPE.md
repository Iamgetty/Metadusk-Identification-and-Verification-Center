# DII–MAS HTTP Message Signature prototype

**Status:** Isolated verifier/response-signer and transport-neutral request-pipeline prototype; test-only, not wired into Identity Core routes.

## Ownership

- MAS signs outbound requests and owns authentication credentials.
- DII verifies the MAS service identity and request signature, then remains authoritative for identity lifecycle, subject references and authorization policy.
- DII signs responses and binds each response to its original request.
- mTLS peer identity validation is separate from RFC 9421 signature verification. Both are mandatory.
- The prototype does not move password verifiers, MFA factors, sessions, refresh tokens or token-signing authority into DII.

## Protocol profile

- RFC 9421 HTTP Message Signatures, pinned to `alg="ed25519"` only.
- RFC 9530 `Content-Digest` with exactly one SHA-256 member, recomputed from the exact received raw body bytes.
- One signature label: `mas-dii-v1`.
- Required request components: method, authority, path, content type, content digest and `x-mas-dii-correlation-id`.
- DII responses bind status and response content digest, as well as the original request method, authority, path, content type, content digest and correlation identifier using RFC 9421 `;req` components.
- The parser receives an injected clock and explicit parser clock-skew settings. A separate injected freshness policy requires `created` and `expires`; no production numerical values are selected here.
- Key resolution is injected and must be scoped to trusted tenant/service context. Request-provided keys or key URLs are never trusted.
- The mTLS peer validator, request-target validator, key resolver, verifier, signer, clock and freshness policy fail closed when absent.

## Transport-neutral orchestration

- DII exposes a prototype `processVerifiedMasRequest` pipeline. It preflights response-signing configuration, verifies the MAS request and exact body bytes, and only then invokes the required application callback. It validates the returned response descriptor and signs the response with original-request `;req` binding.
- The function prepares a signed response but does not write it to a network socket or register an HTTP route. The callback must enforce DII authorization and the selected identity authority's atomic replay/idempotency semantics before any state change.
- The corresponding MAS `sendSignedDiiRequest` helper preflights DII response trust before invoking an injected transport callback, then verifies the exact response bytes and authenticated peer identity before returning.
- The transport callback remains responsible for the approved mTLS transport and for deriving peer identity from its verified TLS peer. Neither side selects an endpoint path, concrete network client, retry policy, certificate authority, freshness number or replay store.

## State and replay boundary

This module verifies authenticity and integrity; it does not authorize an operation or prevent replay. Before any state-changing handler runs, DII must apply authorization and the selected identity authority's atomic idempotency/replay semantics. Until that authority is selected and qualified, registration remains unavailable.

No process-local replay cache, DII database, MIS, KV, Durable Object, R2, queue or fourth state authority is introduced. No production route imports this module.

## Dependency and release boundary

The RFC 9421 candidate is pinned to `@misskey-dev/node-http-message-signatures@1.1.3`, with its three runtime dependencies pinned in the identity-core lockfile. It is a development-only dependency used by the conformance test. It is not a production dependency approval and has not been independently security audited.

No API path, endpoint, freshness number, key provider, service identity name, mTLS certificate algorithm/issuer, KMS/HSM choice, TLS cipher suite, proxy topology, secret, IAM policy, AWS/Cloudflare resource or deployment is selected or changed by this prototype.
