# Verification service

Standalone, provider-neutral HTTP service. It must not depend on an integrator's users, sessions, organizations or database tables.

## Product boundary

This is a headless API. It does not provide dashboards, login screens, verification forms, consent screens, document/biometric capture UX, onboarding flows or end-user portals. Integrators own those experiences. The integrator's frontend must call its own backend; that backend calls this service server-to-server. Never expose service credentials in browser or mobile code.

## Data handling and minimal persistence transition

The former strict no-persistence design is being replaced by the owner-approved minimal-persistence policy in [MTS-MINIMAL-PERSISTENCE-AND-PERSONA-PRODUCTION-POLICY.md](./docs/MTS-MINIMAL-PERSISTENCE-AND-PERSONA-PRODUCTION-POLICY.md). The target model permits only allowlisted verification metadata, normalized outcomes and minimum audit evidence. Identity documents, biometrics, raw Persona payloads, provider free text, credentials and full customer profiles remain prohibited from durable MTS storage and telemetry.

**Transition status:** the policy direction is approved, but the persistence schema/adapter, storage boundary, retention schedule and lifecycle controls are not yet implemented or production-qualified. The existing runtime remains fail-closed and must not be bypassed. No database technology or production storage resource has been selected or authorized. Mutable evidence buffers should be cleared where practical; managed runtimes do not guarantee physical memory erasure.

## Local development

Requires Node.js 24 or later.

```sh
npm ci
npm run typecheck
npm test
npm start
```

The service listens on `0.0.0.0:8080` by default. Set `PORT` and `HOST` to override.

## Runtime and release gate

The standalone `npm start` entrypoint forces `NODE_ENV=production` before loading runtime configuration or binding the HTTP listener. This makes the standalone service fail closed even if its supervisor inherits `NODE_ENV=development`, `test` or an unset value. In production mode, verification readiness remains blocked and verification POST requests return HTTP 503 with `verification_disabled_by_no_persistence_policy` until the approved minimal-persistence implementation and release gates replace the legacy runtime policy.

The exported `createVerificationServer()` factory is also used for local development/test and explicitly approved isolated staging (`NODE_ENV=staging` with `METADUSK_VERIFICATION_STAGING_APPROVED=true`). A custom or embedded production bootstrap must not invoke the factory under a permissive environment; it must use the hardened standalone entrypoint or establish an independently reviewed production policy before server construction. Deployment launch paths still require host-level qualification.

An explicit non-production executable is available as `npm run start:staging`. It requires `NODE_ENV=staging` and `METADUSK_VERIFICATION_STAGING_APPROVED=true`, rejects production Smile ID credentials, and requires explicit OIDC issuer plus country-coverage configuration. Configure only sandbox credentials and approved staging tenant/provider metadata. The default `npm start` entrypoint remains production-forced and fail-closed; do not change its startup policy to enable staging. The container also exposes a separate `staging` build target (`docker build --target staging -f apps/verification/Dockerfile ...`); it defaults the staging approval flag to `false`, so the operator must explicitly set it to `true` only in the isolated non-production environment. The final/default Docker build target remains production-forced.

The production verification POST route currently returns HTTP 503 with `verification_disabled_by_no_persistence_policy`, regardless of runtime/provider configuration. This is a transitional fail-closed gate, not the target product policy. Do not remove it until durable status, tenant isolation, idempotency, callback replay protection, retention/deletion, recovery and privacy/security acceptance are implemented. Process-local rate and concurrency controls do not provide fleet-wide quotas, distributed concurrency limits or durable replay prevention.

The production parser requires a separately approved isolated parser socket. Reference systemd units are templates only, not an approved or deployed configuration. No host, provider, country route, issuer, production key or infrastructure change is authorized by this repository.

The service's bounded JPEG decode, PNG scanline reconstruction and PDF structural parsing are not substitutes for document authenticity, face-match or liveness engines. Production use requires independent decoder qualification and security review.


## Personal identity verification products

The personal identity catalogue includes age, address, phone and email verification alongside document-based KYC. These four checks accept an opaque, customer-owned subject reference and an explicit consent record; they do not require identity evidence in the request. The integrator resolves the reference in its own backend and configures an approved provider adapter to perform the check. Do not send raw phone numbers, email addresses, dates of birth, residential addresses or customer database records to this service.

Supported product/kind pairs:

- `age-verification` → `age_verification`
- `address-verification` → `address_verification`
- `phone-verification` → `phone_verification`
- `email-verification` → `email_verification`

The provider adapter receives only the opaque subject reference, country, consent metadata and product kind. Product-specific least-privilege token scopes are required: `verification:age`, `verification:address`, `verification:phone` and `verification:email` respectively. The general `verification:create` scope does not grant access to these four products. It must use a customer-controlled lookup/provider arrangement where additional subject data is required, return a normalized result, honor cancellation, and retain no request or response data. The service does not invent provider coverage: a product remains unavailable until an approved country route and adapter are configured.


### Personal identity verification product contracts

The SDK supports the following reference-only personal identity products:

| Product ID | Request kind | Required token scope |
| --- | --- | --- |
| `age-verification` | `age_verification` | `verification:age` |
| `address-verification` | `address_verification` | `verification:address` |
| `phone-verification` | `phone_verification` | `verification:phone` |
| `email-verification` | `email_verification` | `verification:email` |

Each request uses an opaque subject reference, country code and captured consent. These products accept an empty evidence array. Integrators resolve the reference and provide any necessary source data directly to their approved provider arrangement. Do not place raw personal data in the request or in logs. A catalogue entry does not imply a live provider route; the country coverage registry and its approval gates remain authoritative.


### Screening product contracts

The reference-only screening products are also exposed through the same SDK contract:

| Product ID | Request kind | Required token scope |
| --- | --- | --- |
| `aml` | `aml_screening` | `verification:aml` |
| `sanctions` | `sanctions_screening` | `verification:sanctions` |
| `pep` | `pep_screening` | `verification:pep` |
| `fraud` | `fraud_risk_assessment` | `verification:fraud` |

These requests accept an opaque individual or business reference, captured consent and no uploaded evidence. Provider matching and source-data resolution happen within the customer-authorized provider integration. Screening outputs are normalized to allowlisted reason codes. No catalogue entry is a claim that a provider, dataset, country route or production entitlement is active.


### Transaction monitoring and Travel Rule contracts

The transaction products use a dedicated bounded transaction context rather than collecting names, account credentials or identity documents in the MTS API request.

| Product ID | Request kind | Required token scope |
| --- | --- | --- |
| `transaction-monitoring` | `transaction_monitoring` | `verification:transaction-monitoring` |
| `travel-rule` | `travel_rule` | `verification:travel-rule` |

The transaction context contains asset code/type, a positive decimal amount, origin and destination country codes, opaque originator and beneficiary references, and optional network/transaction hash metadata. The customer or its approved provider resolves party references. This API does not claim to provide VASP directory coverage, blockchain analytics or live Travel Rule network connectivity; those capabilities require separately approved adapters and country/product routes.


For cross-border transaction products, `countryCode` must match the transaction origin country. The origin and destination countries must each have a current live coverage record for the same product and transaction subject type, and both records must approve the same provider adapter. The response policy version combines both jurisdiction policy versions. An approved origin route alone cannot authorize a cross-border transaction.


### Asynchronous verification updates

The public integration contract is provider-neutral. Customers submit requests to Metadusk Identity and receive normalized results using the MTS response schema. Upstream provider names, job identifiers, user identifiers, callback formats, result codes, endpoints and authentication details are not part of the customer contract.

An async-capable route accepts an opaque customer-generated `correlationId` and returns HTTP 202 with a provider-neutral verification result whose status is `accepted`. The customer callback destination and signing secret are provisioned separately in trusted tenant runtime configuration; neither may be supplied in the verification request. The authenticated request path passes the validated tenant context and callback configuration to an internal async adapter. MTS must not persist callback state; customers remain responsible for durable correlation, replay protection, idempotency and final decision records in their own systems. No customer integration should receive or process an upstream provider callback directly.

Asynchronous verification and customer callback delivery remain disabled in the current release. The callback relay and sandbox-only provider adapters are not production-qualified. Durable state transitions, callback replay protection and idempotency must be implemented under the minimal-persistence policy before production activation.

### Evidence processing

Submitted evidence is validated and processed within the request lifecycle. The service applies bounded parsing and isolated decoding where configured, then passes only validated in-memory material to an approved internal adapter. Parser qualification, document authenticity, biometric/liveness qualification and provider approval are separate gates. A parser result is not an identity decision, and a catalogue entry does not mean that a verification route is enabled.

## Product capability and release contract

The product capability endpoint, `GET /v1/products/:productId/capabilities`, exposes the contract boundary for each product. In addition to implementation status, it reports the exact least-privilege token scope, supported subject types, evidence policy, consent requirement, jurisdiction/provider approval gates and the customer-data retention policy.

The registry is descriptive and fail-closed: every product currently reports `providerIntegrationStatus: not_configured`, `operationalStatus: disabled`, and `customerDataRetention: none`. These values are not environment-overridable. A product cannot become operational because its request schema or SDK type exists. A live route still requires an enabled adapter, current country/product coverage, matching subject and assurance capabilities, and all required legal, provider-contract, security, operations and privacy approvals.

Evidence policies are explicit:

- `required`: the product requires bounded evidence input validated before provider execution.
- `reference_only`: the request carries only an opaque customer-owned subject reference, country and consent; the customer/provider resolves any additional source data.
- `transaction_context`: the request carries bounded transaction metadata and opaque party references, not identity records or account credentials.

The registry is checked against the least-privilege scope catalogue. Scope drift, duplicate product identifiers, empty operation/kind/subject declarations, or an attempt to advertise provider activation, operational availability or customer-data retention causes registry validation to fail. The endpoint returns defensive copies of all public arrays.

This capability contract does not activate a provider or country route, and does not claim any product is ready for production. The current capability registry still reflects the legacy disabled/no-retention runtime state and must be reconciled with the approved minimal-persistence contract in a reviewed implementation change.


## Provider orchestration and routing policy

For a live country/product route, `approvedAdapterKeys` is an ordered policy list. MTS evaluates adapters in that declared order and selects the first adapter that is enabled and matches the country, product, assurance level and exact requested verification kind. The runtime registration order cannot silently change the provider selected for a jurisdiction.

This ordering is not an automatic fallback after a provider failure. A provider execution failure returns a normalized error; MTS does not retry another provider unless a future explicit policy and idempotency-safe contract authorize that behavior. This avoids duplicate or conflicting verification submissions. Country policy remains the authority for provider priority, and every candidate must still satisfy all approval and capability checks.

This routing behavior is part of Batch 7 implementation. It does not activate any adapter or change the current no-live-routes-by-default posture.


## Implementation batches 6–10 — current engineering boundaries

- **Batch 6 — architecture/capabilities:** the capability registry is validated at module initialization. Each product publishes a least-privilege scope, subject types, evidence policy and explicit consent/provider/country approval gates. Provider activation and operational availability remain hard-coded off until a separately reviewed release mechanism exists.
- **Batch 7 — API/orchestration:** country policy controls deterministic provider priority. The service does not silently retry a second provider after a failed submission. Transaction amounts remain decimal strings and are validated without floating-point conversion.
- **Batch 8 — documents/evidence:** PDF parsing, PNG scanline reconstruction and full baseline/progressive JPEG pixel decoding run in a disposable bounded process. The JPEG decoder is pinned to `@jsquash/jpeg@1.6.0` (MozJPEG WebAssembly); decoded pixels are discarded immediately. This is not malware scanning, document-authenticity verification or liveness determination. Independent fuzzing, reproducible build/provenance review and security sign-off remain outstanding.
- **Legacy Batch 9 — privacy/statelessness (superseded policy):** the source-level architecture tests currently prohibit database, cache, object-storage and durable filesystem dependencies. These guards must be replaced with narrowly scoped allowlists and data-leakage regression tests as part of the reviewed minimal-persistence implementation; do not simply remove the guards. Best-effort cleanup traverses ordinary objects, arrays, typed arrays, ArrayBuffers, Maps and Sets for request, provider and native-stage output graphs.
- **Batch 10 — personal identity:** age, address, phone and email checks accept only evidence-free individual-subject requests with explicit consent and opaque customer-owned references. Provider reason codes are allowlisted; arbitrary provider text is never copied into the result.

These controls reduce exposure but do not guarantee physical erasure of immutable JavaScript strings or managed-runtime copies. They also do not establish provider qualification, country approval, legal basis, operational readiness or production approval. MTS remains disabled for production verification while the approved minimal-persistence transition is implemented and independently qualified; the legacy no-persistence runtime gate remains active until then.


The isolated document decoder qualification gate and its acceptance criteria are maintained in [DOCUMENT-PROCESSING-QUALIFICATION.md](./DOCUMENT-PROCESSING-QUALIFICATION.md). Third-party decoder licensing is recorded in [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md). The implementation now exercises real baseline and progressive JPEG decoding, but the overall gate remains open pending adversarial qualification and independent review.


Customer callback delivery is not enabled until the provider-neutral MTS callback boundary, async provider adapter, tenant-bound configuration and end-to-end staging behavior are independently qualified and approved.


The deterministic 256-case JPEG mutation regression is in `src/jpeg-adversarial-corpus.test.ts`; it is not a substitute for coverage-guided fuzzing or independent parser review.
