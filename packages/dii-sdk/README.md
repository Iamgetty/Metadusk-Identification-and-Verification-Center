# @metadusk/dii-sdk

Server-side TypeScript client for **Digital Identity Infrastructure (DII)**. This package is intentionally separate from MTS and contains no verification submission API.

## Install status

Unpublished release candidate. Do not publish until the consolidated release gates pass.

## Usage

```ts
import { DiiClient } from '@metadusk/dii-sdk';

const dii = new DiiClient({
  baseUrl: process.env.METADUSK_IDENTITY_URL!,
  getAccessToken: () => getCurrentDiiSessionToken(),
});
const { identity } = await dii.getCurrentIdentity();
```

The token provider runs per request and must return the authenticated DII bearer session token. The SDK accepts the DII opaque session-token format, does not cache tokens, persist identity data, or expose credentials to browser clients. HTTPS is required outside localhost. Responses are bounded to 1 MiB.

## Identity and application management

```ts
const { identity } = await dii.getCurrentIdentity();
const updated = await dii.updateCurrentIdentity({ displayName: 'Ada Lovelace' });
const applications = await dii.listApplications();
const organisations = await dii.listOrganisations();
const catalogue = await dii.getAuthorizationCatalogue();
```

## Product federation

Register a resource-server audience against confidential applications owned by the authenticated identity. The audience must be a canonical HTTPS origin, including its trailing slash.

```ts
const resource = await dii.createFederationResource({
  name: 'Customer API',
  audience: 'https://api.customer.example/',
  clientIds: ['mdi_app_<32 lowercase hex characters>'],
  scopes: ['customer:read', 'customer:write'],
});
const resources = await dii.listFederationResources();
await dii.revokeFederationResource(resource.id);
```

Federation resource creation is owner-bound by DII. Only active confidential applications owned by the authenticated identity can be granted access. Resource revocation is scoped to the owning identity. Keep this SDK on trusted server-side runtimes; never expose the session token or confidential client credentials in browser code.
