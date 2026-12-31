# DII–MAS signed subject-resolution transport

**Status:** implementation and synthetic mTLS/RFC 9421 end-to-end tests; no production listener or trust material is activated.

## Endpoint

`POST /v1/mas/subjects/resolve` and `POST /v1/mas/subjects/status` are served on the dedicated internal DII MAS HTTPS listener. Neither is exposed through the public identity API.

The request requires all of the existing MAS service-channel controls:
- a trusted MAS client certificate over mTLS;
- one Ed25519 RFC 9421 HTTP Message Signature covering method, authority, path, content type, exact content digest and correlation ID;
- an independently trusted MAS public key and a fresh signature with nonce;
- atomic consumption by the already-selected durable DII replay authority under `dii.mas.subject-resolution`;
- an operation authorization decision for the exact tenant, principal type, principal reference and client.

## Request

The JSON request is exact-shape and credential-free:

```json
{
  "contractVersion": "0.1",
  "tenantId": "tenant-reference",
  "principalType": "person",
  "principalRef": "dii-principal-reference",
  "clientId": "dii-client-reference"
}
```

Supported principal types are `person` and `service` where the selected authority has an explicit mapping. The PostgreSQL adapter supports both. The built-in State Authority registration path currently provisions person mappings only, so service requests there return `not_found` until a service-principal enrollment mapping is implemented. `organisation` is reserved by the contract but returns `not_found` until an explicit organisation-principal mapping is introduced; it is never inferred from an owner identity.

## Resolution authority

The DII PostgreSQL implementation resolves only the exact tenant, client, configured MAS authority and principal tuple. It checks:
- the MAS subject link is active;
- the person identity or service identity is active;
- the principal remains in the bound DII organisation;
- the DII client/resource binding and tenant/organisation binding remain active;
- the application client, owner and owner membership remain active;
- the tenant-binding evidence still verifies against the independent MAS evidence verifier.

A revoked, expired, substituted or unavailable tenant-binding evidence record makes resolution fail closed. The implementation uses the existing DII identity database and existing MAS evidence verifier; it creates no MAS shadow credentials or additional state store. The subject-resolution repository is supplied from the selected DII persistence authority. The PostgreSQL adapter uses the existing DII subject-link, tenant-binding and client-resource tables and re-verifies the MAS tenant-binding evidence on each resolution. The built-in DII State Authority adapter resolves the durable principal index stored alongside its original registration record and uses the same Durable Object for replay protection. Other non-PostgreSQL profiles must supply an equivalent qualified durable subject-resolution service.

## Subject-reference status for session and refresh validation

The same dedicated listener also exposes `POST /v1/mas/subjects/status`. This is a separate operation from principal resolution: MAS already holds a DII-issued immutable `subjectRef` in its session/refresh state and needs DII to re-check whether that reference remains active before issuing or rotating credentials.

The status request is exact-shape and contains only `contractVersion`, `tenantId`, `subjectRef` and `clientId`. The service channel authorizes operation `dii.identity.resolve_subject_reference` for the exact tenant/client/subject tuple and consumes its nonce under the separate replay scope `dii.mas.subject-reference-status`. The service resolves the reference directly against the DII State Authority; it does not consult MAS password, session or credential storage.

The response is signed by DII and request-bound. An active response includes only the original `tenantId`, `clientId`, `subjectRef` and `status`; inactive responses echo only `tenantId`, `clientId` and status. This binds the result to the requesting MAS client. DII's internal `identityId` and `serviceIdentityId` are never returned. Disabled, missing and ambiguous results contain no subject reference. Cross-tenant, substituted-reference, unknown-key, revoked-certificate, replay and State Authority failures fail closed.

## Response

Every resolution result is signed by DII and bound to the original request:

| Result | HTTP | Response |
|---|---:|---|
| active | 200 | `{ contractVersion, tenantId, status: "active", subjectRef }` |
| disabled | 403 | privacy-safe status only |
| not_found | 404 | privacy-safe status only |
| ambiguous | 409 | privacy-safe status only |

Inactive, missing and ambiguous results never disclose `subjectRef`. Authentication, signature, replay and authority outages fail closed.

## Runtime and validation

The existing dedicated MAS mTLS listener exposes both routes only when their State Authority-backed services are explicitly configured and healthy. The Node service channel gives subject-resolution requests a distinct durable replay namespace. Registration continues to use its existing route and replay scope.

CI tests exercise principal and client scoping, active/inactive/ambiguous results, independent tenant-evidence revocation, signed mTLS requests, request-bound DII responses, replay protection and key rotation. All end-to-end certificates and Ed25519 keys are ephemeral test fixtures. No production route, key, secret, certificate, database migration, infrastructure or deployment is changed.
