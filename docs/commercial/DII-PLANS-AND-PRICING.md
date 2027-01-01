# DII plans, pricing and commercial entitlements

**Status:** commercial architecture defined; prices, allowances, billing provider and launch availability require approval. This document does not authorize charging customers or activating MIS.

## 1. Commercial model

DII is one product with four customer-facing installation options: Standalone, Customer Database, Metadusk MIS and Delegated Customer Identity. The first three define persistence arrangements; Delegated Customer Identity defines delegated customer administration over a DII-provided identity tenant. DII remains the identity provider. A customer-operated or third-party identity provider is not required. Internal DII State Authority usage for first-party standalone is not a separate customer plan.

Use a subscription (monthly or annual) with clearly disclosed usage allowances. Usage-based charges may be added only for defined, measurable billable activity. Do not charge for internal health checks, retries, maintenance, failed requests caused by DII, or customer-owned infrastructure.

The machine-readable plan catalogue is `apps/identity-core/config/commercial-plans.json`. It is a product/commercial definition, not a payment processor integration. All prices and quantitative allowances are intentionally unset until approved.

## 2. Plans

### DII Standalone — entry

- Database-free DII application; first-party standalone uses the explicitly selected DII State Authority for durable identity/lifecycle state.
- The State Authority integration and complete first-party runtime are not yet production-qualified. Keep production selection disabled until identity, organisation, policy, MAS integration, audit, privacy and recovery conformance pass.
- Never substitute process-local memory, a DII-owned database, customer PostgreSQL or MIS when the State Authority is unavailable.
- Do not advertise volatile preview behavior as the standalone product contract or claim production durability before qualification.
- Commercial pricing must account for the actual internal State Authority operating cost and must not be set until approved.

### DII Customer Database — professional

- Customer connects a PostgreSQL database they own and control.
- DII package includes the supported driver, adapters, versioned schema/migration bundle, preflight validation and conformance tooling.
- Durable capabilities are available only where the selected adapters pass qualification.
- Customer is responsible for database hosting, credentials, schema application, backups, retention, access policy, availability and recovery.
- Price DII licensing and defined DII usage. Do not bundle or charge for database hosting that Metadusk does not provide.

### DII with Metadusk MIS — premium, optional customer mode

- MIS is an optional managed persistence/data-management choice and must be included as a supported, production-qualified option in the DII launch release.
- It is not a mandatory dependency for standalone DII or customer-owned storage.
- **Current status:** MIS and its DII adapter are not yet production-qualified; keep selection and checkout disabled until implementation, conformance, security, recovery, operational and commercial approvals pass. This is a launch gate, not a post-launch feature.
- Before enabling the plan, qualify the DII adapter and define storage, operation, availability, recovery, retention, support and service-level costs.

### DII Delegated Customer Identity — enterprise

- DII remains the identity provider and identity authority for the customer's tenant.
- Customer administrators receive delegated control over their tenant, organizations and applications, subject to DII's tenant isolation and authorization policies.
- Authentication credentials, authenticators, sessions and token issuance remain within the approved DII/MAS product boundary; the customer does not need to supply another identity provider.
- Customer applications and directories may optionally integrate with DII through supported APIs and SDKs.
- **Current status:** visible in the catalogue but not selectable; pricing and usage allowances are unset pending commercial approval.
- Do not infer that the customer must use a Metadusk-owned database, MAS credential custody or first-party DII State Authority.

## 3. Pricing dimensions

The initial commercial structure should support:

1. **Subscription:** monthly and annual billing, with annual discount only after commercial approval.
2. **Monthly active identities:** distinct identities completing an authenticated or identity-management action in the billing month.
3. **Billable identity operations:** explicitly enumerated lifecycle/security operations. Exclude health checks, internal retries and maintenance.
4. **Managed storage:** applicable only to the future MIS-managed plan, not customer-owned databases or standalone volatile memory.

Each plan must define included allowances, measurement windows, overage rates, alerts and any hard caps before checkout is enabled. No surprise overages and no silent plan upgrades.

## 4. Global pricing and tax

- Use USD as the initial catalogue reference currency.
- Add local currencies only when supported by the payment provider and approved finance/tax rules.
- Show the currency, billing interval, included usage, overage policy, taxes and renewal terms before payment.
- Calculate applicable taxes and regional pricing at checkout; do not hardcode a Nigeria-only price or market assumption.
- Keep prices in server-controlled commercial configuration, not in installer source code or customer-editable environment files.

## 5. Installer and entitlement behavior

The installer must present all four customer-facing installation options and their commercial availability together:

| Installation option | Plan | Selection behavior |
|---|---|---|
| Standalone | DII Standalone | First-party standalone uses the explicitly selected DII State Authority durable-state plane; selectable only after full runtime qualification and release approval. |
| Customer-owned PostgreSQL | DII Customer Database | Selectable only after the database adapter and required features are qualified. |
| Metadusk MIS | DII with Metadusk MIS | Required launch option; currently disabled until MIS and the DII adapter are released and qualified. |
| Delegated Customer Identity | DII Delegated Customer Identity | DII provides identity services; customer receives delegated tenant, organization and application administration. No external identity provider is required. Selection remains gated on DII delegated-administration and tenant-isolation qualification. |

The installer must not collect payment credentials or create a subscription. Checkout and subscription management belong to a separate billing boundary.

At activation, the commercial entitlement and technical runtime configuration must both be validated:
- A paid entitlement cannot enable a runtime feature that the selected persistence mode does not support.
- A runtime mode cannot be enabled merely because a customer has a subscription to a different plan.
- A plan change requires explicit customer consent.
- A persistence-mode change requires a reviewed migration/cutover plan; changing one environment variable must never switch a live tenant's data authority.
- If billing authority is unavailable, follow the documented subscription grace/suspension policy; never corrupt or delete customer identity data as a billing enforcement mechanism.

## 6. Approval gates before charging

Do not enable checkout or represent prices as approved until Metadusk has approved:
- Exact monthly and annual prices by plan and currency.
- Included active identities and billable operation allowances.
- Overage rates, caps, alerts and grace periods.
- Payment provider, invoicing, refunds, cancellation and tax handling.
- Trial policy, if any.
- Enterprise pricing and support/SLA commitments.
- Privacy, retention and metering data minimization.

MIS additionally requires a released and qualified MIS service and adapter before it can be selected for production or sold; this qualification is part of launch readiness.

## 7. Non-goals

- No price points or usage limits are invented in this version.
- No payment gateway, checkout, subscription database, billing webhook or invoice workflow is implemented here.
- No customer database is provisioned by Metadusk through this commercial definition.
- No MIS runtime dependency, endpoint, secret or deployment resource is introduced.
- No production infrastructure or customer data is changed.

## 8. Plan selector CLI

The identity-core package exposes a read-only plan selector:

```bash
npm run plans -- --list
npm run plans -- --list --json
npm run plans -- --select dii_standalone
npm run plans -- --select dii_standalone --json
```

The selector reads the versioned commercial catalogue and returns a machine-readable handoff containing the selected plan, installation mode, supported capabilities, exclusions and release-approval requirement. It deliberately does not generate runtime configuration, collect payment details, create subscriptions or enable checkout.

Only plans whose catalogue availability is explicitly approved for selection can be selected. Customer Database, MIS and Delegated Customer Identity remain visible in the catalogue but fail closed until their respective commercial and technical release conditions are approved. MIS remains unavailable while its implementation and adapter qualification are incomplete. Delegated mode remains unavailable until DII delegated-administration, tenant-isolation and onboarding qualification are complete. A customer-provider adapter is not a prerequisite.

The selector's output is not a billing entitlement or proof of a paid subscription. A future installer must verify a server-issued entitlement separately before provisioning a commercial deployment.

The DII Installation Manager's read-only plan builder is exposed as `npm run installation:plan -- --list --json` and `npm run installation:plan -- --plan dii_delegated_customer --hosting customer_hosted`. It models all four installation modes across Metadusk-hosted and customer-hosted locations. It returns only a non-secret plan; it does not collect credentials, generate runtime configuration, execute preflight, deploy services or activate production.

## Entitlement enforcement boundary

The future server-side entitlement trust and verification contract is documented in [DII entitlement verification](./DII-ENTITLEMENT-VERIFICATION-CONTRACT.md). DII currently has no commercial entitlement issuer or trusted commercial signing key, so plan selection is not proof of payment and cannot unlock paid capabilities. Do not accept client-supplied plan IDs or environment variables as entitlements. Runtime enforcement remains disabled until the commercial authority, key custody/rotation, tenant mapping, revocation and usage-counter authority are approved.
