# Persona API-triggered Workflow integration

## Confirmed Sandbox Workflow

- Workflow: `wfl_A1bYKFHMbpUMAMC7fqAVLChAcMheCd`
- Workflow Version: `wfv_A1bYKFHPpw6dcdHu8rBXUEeVtEmWM7`
- Published, live and `trigger-api`; exact-version read-only preflight passed.
- Confirmed graph: API Trigger → Find or Create Account → Create Inquiry → Output.
- The API Trigger schema exposes one required top-level `fields` object. Configured custom fields are nested inside it.
- **Confirmed trigger field key:** `mts_account_reference`.
- **Confirmed Find or Create Account → Identifier expression:** `Trigger_params.fields.mts_account_reference`.
- The Workflow Version declares one required top-level object input named `fields`. Its expanded API Trigger schema requires two string properties: `mts_callback_state` and `mts_account_reference`. MTS sends both directly inside `data.attributes.fields`. The callback-named value is an opaque inert compatibility value only; this integration has no callback endpoint, webhook, or delivery action.

The older Workflow `wfl_A1bYKFH2nzGbpDUTK6aruQbbPeb5uu` / version `wfv_A1bYKFHPX8wSTSsn5RpPcP12SWdqcg` is historical and incompatible: it is event-triggered, not API-triggered. Do not configure it.

## Request and result flow

1. The consuming product owns consent, profile collection, evidence capture, progress and customer-facing decisions.
2. MTS validates tenant authorization, country, product/assurance scope, consent, profile and evidence before provider submission.
3. MTS derives an opaque pseudonymous Account Reference ID scoped to tenant + subject + verification attempt. Retries of the same attempt use the same correlation ID; distinct attempts get distinct references.
4. MTS maps the configured profile and document fields into Persona's top-level `fields` object. The reference field is `mts_account_reference`, mapped in Persona to Find or Create Account's Reference ID identifier.
5. MTS validates the exact published Workflow Version and submits the API-triggered Workflow Run. Persona's Workflow creates the Inquiry and attaches it to the Account returned by Find or Create Account.
6. MTS returns an AES-256-GCM encrypted, expiring, tenant-bound verification handle. It contains the Workflow Run ID and Inquiry correlation reference; no durable verification state is stored.
7. On authenticated polling, MTS decrypts the handle in memory and queries Persona List Inquiries with `filter[reference-id]`. It requires exactly one matching Inquiry, exact reference equality, no additional page, and the configured Inquiry Template relationship.
8. MTS bases the verification outcome on the Inquiry status—not Workflow Run completion.

## Outcome mapping

- Inquiry `approved` → `completed / verified`.
- `created`, `pending`, `needs_review` → `processing`.
- `declined`, `failed`, `expired`, or terminal `completed` without explicit approval → `completed / not_verified`.
- No Inquiry yet → `processing` while the Workflow is still running.
- Unknown statuses, multiple matches, pagination, mismatched reference/template, malformed responses, provider errors, expired or tenant-mismatched handles fail closed. Never infer approval from Workflow Run completion.

## Correlation trade-off

The confirmed Workflow has no configured Inquiry-note mapping or Update Object step. The selected supported correlation method uses a separate Persona Account Reference ID for each verification attempt. This avoids undocumented output fields, callbacks, webhooks, Transactions, and Make HTTPS Request. It also means separate Persona Accounts are created for separate attempts rather than grouping all attempts under one stable Account. This is an intentional trade-off. The synthetic Sandbox path is qualified; the adapter remains disabled pending the separate production-readiness and activation review.

## Security and privacy

- Persona is a backend provider only; no Persona UI, SDK, redirect, callback or webhook is used by this Workflow integration.
- No Persona Transactions API, resource, status or event is used.
- No customer identity data or provider payloads are persisted by this stateless path.
- Verification handles are encrypted, expiring and tenant-bound; raw run IDs are never returned.
- Workflow adapter remains disabled by default. No production activation or deployment.

## Eight-country cohort qualification gate

The initial MTS launch cohort is Nigeria (NG), Kenya (KE), South Africa (ZA), Ghana (GH), Egypt (EG), Uganda (UG), Rwanda (RW) and Senegal (SN). Cohort membership is not provider coverage. A country is not launch-ready merely because it is in this list or has a syntactically valid Persona mapping.

For sandbox activation, each of the eight country entries must carry:
- `partnerActivationConfirmed: true`;
- an opaque `partnerEvidenceRef` to the partner administrator's country/product confirmation;
- a canonical UTC `partnerConfirmedAt` timestamp no more than 365 days old;
- `partnerConfirmedBy: "partner_admin"`; and
- `partnerEvidenceConfigSha256`, computed from that country's exact workflow ID/version, Inquiry Template, ID-class allowlist, profile/evidence field mappings, required evidence, products and assurance levels.

Changing any country mapping or product scope invalidates the associated approval digest. All eight countries are enabled as one cohort; a partial mapping set, missing country, missing KYC scope, missing/stale evidence, or any country without a current fully approved live KYC/assurance coverage record mapped to its exact Persona adapter prevents activation. Disabled configuration may still be used for local structural tests, but it cannot submit a provider request. The repository currently records the confirmed Nigeria mapping; do not invent the remaining seven mappings or partner evidence.

## Protected configuration

`METADUSK_PERSONA_WORKFLOW_CONFIG_FILE` points to an owner-protected JSON file (absolute path, service-owned regular file, mode `0400` or `0600`, maximum 64 KiB). Each country mapping pins:
- exact Workflow ID and Workflow Version ID;
- `accountReferenceField: "mts_account_reference"` (must match the API Trigger field key exactly);
- optional profile-field mappings (empty for the confirmed Nigeria template) and exact evidence field names;
- required evidence types;
- supported product IDs and assurance levels.

The Persona sandbox API key and Inquiry Template ID are supplied through `METADUSK_PERSONA_WORKFLOW_SECRETS_FILE`, a separate service-owned JSON file containing only `apiKey` and `inquiryTemplateId`. The file must be a regular non-symlink file owned by the service UID with mode `0400` or `0600`; the loader rejects extra keys, non-sandbox credentials, malformed identifiers and permissive file modes. This is separate from the country mapping file. The mapping must use the new Workflow and its exact published API-trigger version. Never infer country document support from the eight-country engineering cohort (NG, KE, ZA, GH, EG, UG, RW, SN). Persona Sandbox API credentials do not expose the selected Inquiry Template's complete field schema; confirm every mapped field name and requirement in the Persona dashboard. Do not provision or use a production API key solely to discover template fields.

## Verification-ID key

Set `METADUSK_VERIFICATION_ID_KEY_FILE` to an absolute path containing canonical base64 for a 32-byte AES-256 key. The Persona Workflow runtime uses this dedicated key; the legacy callback-state key is accepted only as a migration fallback. The file must be a regular file owned by the service UID with mode `0400` or `0600`; symlinks are rejected. The key is loaded in memory and cleared on shutdown. The legacy callback-state key is a migration fallback only; new deployments should use the dedicated verification-ID key.

## Validation and release gates

- Exact Workflow/version preflight: passed.
- Focused branch validation: typecheck, no-persistence checks, compile and all 241 verification-service tests passed before the latest focused test assertion.
- The focused test now additionally asserts that the outgoing API Trigger `fields.mts_account_reference` equals the exact Account Reference ID mapped in Persona.
- Synthetic Sandbox trigger-to-Inquiry qualification passed in GitHub Actions run [48629959791](https://github.com/Iamgetty/metadusk-identity/actions/runs/48629959791): Persona accepted the exact API-triggered Workflow, created the synthetic Account/Inquiry path, and List Inquiries returned exactly one Inquiry with the expected Account Reference and configured template. The test sent no identity details or documents and did not approve or decline the Inquiry.
- Latest focused Persona adapter validation [48633457855](https://github.com/Iamgetty/metadusk-identity/actions/runs/48633457855) and full Verification Platform CI [48633457966](https://github.com/Iamgetty/metadusk-identity/actions/runs/48633457966) passed.
- The product owner has already supplied and confirmed the nine Government ID classes and the Nigeria Inquiry Template field mapping (`country_code`, `selected_id_class`, `front_photo`, `back_photo`, `center_photo`, `left_photo`, `right_photo`). These are implemented as exact user-facing strings and field keys; no further user confirmation is required. Remaining release qualification is automated Sandbox adapter/configuration validation and provider-contract checks; production credentials are outside this Sandbox task. The product owner has confirmed that security, privacy, legal and operational reviews are approved. Unit and HTTP tests already cover approval/decline mapping, unknown states, retry/idempotency, tenant mismatch, expiry, malformed handles, ambiguous/paginated Inquiry results, provider failures, rate limits and customer-response privacy. The one synthetic Sandbox run did not submit identity details/documents or produce an approval/decline decision.
- No real customer evidence, production activation or deployment is authorized. Merging this backend implementation does not enable Persona routes or permit production use; adapter activation remains a separate approval and release gate.


## Mainline port status

This document describes the API-triggered Workflow implementation ported onto the mainline service architecture. The port preserves the existing callback-based provider path for legacy adapters and adds a separate callback-free Persona polling path. Persona is not used by the customer browser and does not expose hosted Persona links, SDKs, redirects, callbacks, webhooks or Transactions.

The Persona adapter is disabled by default. Sandbox activation requires all of the following: the service-owned configuration file states `environment: "sandbox"` and `enabled: true`; the runtime setting is `METADUSK_PERSONA_WORKFLOW_ENABLED=true`; all eight MTS launch-country mappings are present; every country mapping has current partner-administrator evidence bound to its exact workflow, version, Inquiry Template, ID-class allowlist, evidence fields, products and assurance levels; and every country includes the approved `kyc` product. The protected-file and runtime gates must agree. Evidence references are opaque metadata only; the partner confirmation must be independently reviewed outside this repository. A missing, stale, future-dated, mismatched or incomplete country approval prevents the complete cohort from enabling. Runtime composition also verifies that all eight country/product/assurance entries are current and live, all legal/provider/security/operations/privacy approvals are true, and the selected adapter for each route is the matching Persona country adapter. The loader accepts only a Persona Sandbox API key and constructs Persona clients with `environment: "sandbox"`. The production entrypoint remains blocked by the service's strict no-persistence release policy; only the explicitly approved staging entrypoint can execute provider requests. A successful CI run or merge does not authorize production activation.

The mainline runtime reads sandbox credentials only from the protected file above. No AWS Secrets Manager resource or production Persona credential is created or required by this code port.


## Screenshot-confirmed Nigeria template request mapping

The MTS request contract and Persona adapter now support the screenshot-confirmed template field keys:

- `country_code`: populated from the validated MTS request country (`NG` for this mapping).
- `selected_id_class`: populated from the explicit `selectedIdClass` request property and checked against the country mapping's configured allowlist.
- `front_photo` and `back_photo`: separate government-ID evidence items.
- `center_photo`, `left_photo`, and `right_photo`: three separately supplied selfie captures. MTS evidence types are `selfie_center`, `selfie_left`, and `selfie_right`; one capture is never copied into multiple fields.

The nine user-facing ID-class labels below are the approved values for `selected_id_class` in this integration. MTS validates the exact selected label against the configured country allowlist and submits it without inventing uppercase slugs or alternate codes. The adapter fails closed if the selected class is not in that allowlist, or if any required evidence is missing.

The request contract permits up to seven evidence items with the existing per-file and total-byte limits. Selfie-angle evidence must be JPEG or PNG, not PDF. The public MTS SDK exposes the new evidence types and `selectedIdClass`.

This change only provides validated request and adapter mapping support. It does not configure production country mappings, enable Persona, change the Workflow, or authorize deployment. Persona remains disabled pending synthetic qualification with the exact template option values and the full GitHub Actions suite.

### Government ID classes confirmed by the product owner

The Government ID selection presented by Metadusk Identity must include these nine document classes:

1. Passport
2. Driver’s Licence
3. Voter’s Card
4. National ID
5. Passport Card
6. Permanent Resident Card
7. Non-Citizen Travel Documents
8. Visa
9. Work Permit

These are the approved values sent in `selected_id_class`; the runtime `supportedIdClasses` allowlist uses these exact strings. Do not replace them with guessed uppercase slugs. The Nigeria mapping uses the selected template's `selected_id_class` field. This list does not imply that every document class is valid for every country; country availability remains constrained by the configured country mapping and applicable policy.


### Runtime mapping for the confirmed Nigeria template

The current confirmed template requires no additional profile-field assumptions. Its country entry uses:
```json
{
  "countryCode": "NG",
  "workflowId": "wfl_A1bYKFHMbpUMAMC7fqAVLChAcMheCd",
  "workflowVersionId": "wfv_A1bYKFHPpw6dcdHu8rBXUEeVtEmWM7",
  "accountReferenceField": "mts_account_reference",
  "countryCodeField": "country_code",
  "idClassField": "selected_id_class",
  "supportedIdClasses": [
    "Passport", "Driver’s Licence", "Voter’s Card", "National ID",
    "Passport Card", "Permanent Resident Card", "Non-Citizen Travel Documents",
    "Visa", "Work Permit"
  ],
  "fields": {},
  "required": [],
  "evidenceFields": {
    "government_id_front": "front_photo",
    "government_id_back": "back_photo",
    "selfie_center": "center_photo",
    "selfie_left": "left_photo",
    "selfie_right": "right_photo"
  },
  "requiredEvidence": [
    "government_id_front", "government_id_back",
    "selfie_center", "selfie_left", "selfie_right"
  ],
  "productIds": ["kyc"],
  "assuranceLevels": ["standard"]
}
```
