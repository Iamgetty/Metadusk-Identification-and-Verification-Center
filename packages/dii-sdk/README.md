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

## Application and organisation administration

Application owners can update granted scopes, rotate a confidential application's secret, and revoke an application. Organisation administrators can manage memberships and organisation-scoped service identities. These operations are authorized by DII against the authenticated identity's organisation permissions.

```ts
await dii.updateApplicationScopes(applicationId, ['openid', 'profile']);
const rotatedApplication = await dii.rotateApplicationSecret(applicationId);
await dii.revokeApplication(applicationId);

const members = await dii.listOrganisationMembers(organisationId);
await dii.addOrganisationMember({ organisationId, identityId, role: 'member' });
await dii.updateOrganisationMemberRole({ organisationId, identityId, role: 'admin' });
await dii.removeOrganisationMember(organisationId, identityId);

const serviceIdentities = await dii.listServiceIdentities(organisationId);
const serviceIdentity = await dii.createServiceIdentity({
  organisationId,
  name: 'Build agent',
  scopes: ['organisation:read'],
});
await dii.updateServiceIdentityScopes({
  organisationId,
  serviceIdentityId: serviceIdentity.serviceIdentity.id as string,
  scopes: ['organisation:read'],
});
await dii.rotateServiceIdentitySecret(organisationId, serviceIdentity.id as string);
await dii.revokeServiceIdentity(organisationId, serviceIdentity.id as string);
```

Application and service-identity creation/rotation responses include newly issued credentials (`clientSecret`); capture them securely at creation/rotation time. The SDK does not persist secrets. Keep all calls on trusted server-side runtimes.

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

## Account security and session lifecycle

The SDK also exposes the authenticated account-security endpoints:

```ts
const sessions = await dii.listSessions();
await dii.revokeAllSessions();
await dii.changePassword({ currentPassword, newPassword });

const enrollment = await dii.beginMfaEnrollment('totp');
await dii.confirmMfaEnrollment({
  challengeId: enrollment.challengeId as string,
  response: totpCode,
});

const disableChallenge = await dii.beginMfaDisable('totp');
await dii.disableMfa({
  method: 'totp',
  challengeId: disableChallenge.challengeId as string,
  response: totpCode,
});

// End the current DII session.
await dii.logout();
```

MFA challenge payloads are provider-defined; pass the challenge identifier and proof returned by the configured provider. WebAuthn responses can be passed as structured objects. Password and MFA operations remain subject to the customer's configured identity-provider capabilities and DII account-security rate limits.
