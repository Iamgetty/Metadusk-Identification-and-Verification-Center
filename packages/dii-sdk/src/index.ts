export interface DiiClientOptions {
  baseUrl: string;
  getAccessToken: () => string | Promise<string>;
  fetcher?: typeof fetch;
  timeoutMs?: number;
}
export interface DiiIdentity {
  id: string;
  email: string | null;
  displayName: string | null;
  status: 'active' | 'suspended' | 'closed';
}
export interface DiiApplication {
  id: string; clientId: string; name: string; type: 'public' | 'confidential';
  redirectUris: string[]; status: 'active' | 'revoked'; createdAt: string; updatedAt: string;
}
export interface DiiOrganisation {
  id: string; name: string; status: 'active' | 'suspended'; createdAt: string; updatedAt: string;
}
export interface DiiOrganisationMember {
  identityId: string;
  role: 'owner' | 'admin' | 'developer' | 'member';
  status: 'active';
  joinedAt: string;
}
export interface DiiServiceIdentity {
  id: string;
  organisationId: string;
  name: string;
  scopes: string[];
  status: 'active' | 'revoked';
  createdAt: string;
  updatedAt: string;
}
export interface DiiServiceIdentityCredential {
  serviceIdentity: DiiServiceIdentity;
  clientSecret: string;
}
export interface DiiFederationResource {
  id: string; ownerIdentityId: string; name: string; audience: string;
  clientIds: string[]; scopes: string[]; status: 'active' | 'revoked';
  createdAt: string; updatedAt: string;
}
export interface DiiAuthorizationCatalogue {
  permissions: string[];
  roles: Record<string, string[]>;
  policyVersion: string;
}
export interface DiiPermissionDecision {
  allowed: boolean; reason: string; permission: string; organisationId: string; policyVersion: string;
}
export class DiiSdkError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message); this.name = 'DiiSdkError';
  }
}
const TOKEN = /^[A-Za-z0-9._~-]{40,128}$/;
const ORG = /^mdi_org_[a-f0-9]{32}$/;
const MAX = 1024 * 1024;

async function withinTimeout<T>(operation: () => T | Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error('Timed out')), timeoutMs); }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function boundedJson(response: Response): Promise<unknown> {
  if (!response.body) throw new Error('Missing response body');
  const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  try {
    while (true) {
      const part = await reader.read(); if (part.done) break;
      size += part.value.byteLength;
      if (size > MAX) { await reader.cancel().catch(() => undefined); throw new Error('Response too large'); }
      chunks.push(part.value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown; }
    finally { bytes.fill(0); }
  } finally { for (const chunk of chunks) chunk.fill(0); reader.releaseLock(); }
}

export class DiiClient {
  private readonly origin: string; private readonly token: DiiClientOptions['getAccessToken'];
  private readonly fetcher: typeof fetch; private readonly timeout: number;
  constructor(options: DiiClientOptions) {
    let url: URL; try { url = new URL(options.baseUrl); } catch { throw new TypeError('A valid DII URL is required.'); }
    if ((url.protocol !== 'https:' && !['localhost','127.0.0.1'].includes(url.hostname)) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new TypeError('DII URL must be HTTPS without credentials, path, query or fragment.');
    if (typeof options.getAccessToken !== 'function') throw new TypeError('A server-side token provider is required.');
    this.origin = url.origin; this.token = options.getAccessToken; this.fetcher = options.fetcher ?? fetch; this.timeout = options.timeoutMs ?? 15000;
    if (!Number.isInteger(this.timeout) || this.timeout < 1000 || this.timeout > 60000) throw new TypeError('timeoutMs must be 1000–60000.');
  }
  private async request<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
    let token: string; try { token = await withinTimeout(this.token, this.timeout); }
    catch { throw new DiiSdkError(0, 'token_provider_error', 'A DII access token could not be obtained.'); }
    if (typeof token !== 'string' || !TOKEN.test(token) || token.length > 16384) throw new TypeError('The token provider returned an invalid DII session token.');
    let response: Response;
    try { response = await this.fetcher(new URL(path, this.origin), { method, headers: { authorization: 'Bearer '+token, accept:'application/json', ...(body === undefined ? {} : {'content-type':'application/json'}) }, ...(body === undefined ? {} : {body:JSON.stringify(body)}), cache:'no-store', redirect:'error', signal:AbortSignal.timeout(this.timeout) }); }
    catch { throw new DiiSdkError(0,'transport_error','The DII service could not be reached.'); }
    if (response.status === 204) return undefined as T;
    let payload: unknown; try { payload = await boundedJson(response); } catch { throw new DiiSdkError(response.status,'invalid_response','DII returned an invalid or oversized response.'); }
    if (!response.ok) { const e = payload as {error?:{code?:string;message?:string}}; throw new DiiSdkError(response.status,e?.error?.code ?? 'request_failed',e?.error?.message ?? 'DII request failed.'); }
    return payload as T;
  }
  async getCurrentIdentity(): Promise<{identity:DiiIdentity}> { return this.request('/v1/identities/me'); }
  async createApplication(input:{name:string;type:'public'|'confidential';redirectUris:string[];scopes?:string[]}):Promise<{application:DiiApplication;clientSecret:string|null}> {
    if (!input.name.trim() || !Array.isArray(input.redirectUris)) throw new TypeError('Application name and redirect URI list are required.');
    return this.request('/v1/applications','POST',input);
  }
  async listApplications():Promise<DiiApplication[]> { return (await this.request<{applications:DiiApplication[]}>('/v1/applications')).applications; }
  async createOrganisation(name:string):Promise<DiiOrganisation> { if(typeof name!=='string'||!name.trim()) throw new TypeError('Organisation name is required.'); return (await this.request<{organisation:DiiOrganisation}>('/v1/organisations','POST',{name})).organisation; }
  async listOrganisations():Promise<DiiOrganisation[]> { return (await this.request<{organisations:DiiOrganisation[]}>('/v1/organisations')).organisations; }
  async updateCurrentIdentity(input:{displayName:string|null}):Promise<{identity:DiiIdentity}> {
    if (input.displayName !== null && (typeof input.displayName !== 'string' || input.displayName.trim().length < 1 || input.displayName.length > 120)) throw new TypeError('displayName must be null or contain 1–120 characters.');
    return this.request('/v1/identities/me','PATCH',input);
  }
  async getAuthorizationCatalogue():Promise<DiiAuthorizationCatalogue> {
    return this.request('/v1/authorization/catalogue');
  }
  async createFederationResource(input:{name:string;audience:string;clientIds:string[];scopes:string[]}):Promise<DiiFederationResource> {
    if (typeof input.name !== 'string' || input.name.trim().length < 2 || input.name.trim().length > 100) throw new TypeError('Resource name must contain 2–100 characters.');
    let audience:URL; try { audience = new URL(input.audience); } catch { throw new TypeError('A canonical HTTPS audience origin is required.'); }
    if (audience.protocol !== 'https:' || audience.username || audience.password || audience.pathname !== '/' || audience.search || audience.hash || audience.href !== input.audience) throw new TypeError('A canonical HTTPS audience origin is required.');
    if (!Array.isArray(input.clientIds) || input.clientIds.length < 1 || input.clientIds.length > 20 || new Set(input.clientIds).size !== input.clientIds.length || input.clientIds.some(v => typeof v !== 'string' || !/^mdi_app_[a-f0-9]{32}$/.test(v))) throw new TypeError('One to 20 unique application client IDs are required.');
    if (!Array.isArray(input.scopes) || input.scopes.length < 1 || input.scopes.length > 50 || new Set(input.scopes).size !== input.scopes.length || input.scopes.some(v => typeof v !== 'string' || !/^[a-z][a-z0-9:_-]{0,79}$/.test(v))) throw new TypeError('One to 50 unique valid resource scopes are required.');
    return this.request('/v1/federation/resources','POST',input);
  }
  async revokeFederationResource(resourceId:string):Promise<boolean> {
    if (!/^mdi_res_[a-f0-9]{32}$/.test(resourceId)) throw new TypeError('A valid federation resource ID is required.');
    const result = await this.request<{revoked:boolean}>(`/v1/federation/resources/${resourceId}`,'DELETE');
    return result.revoked === true;
  }
  async listFederationResources():Promise<DiiFederationResource[]> {
    return (await this.request<{resources:DiiFederationResource[]}>('/v1/federation/resources')).resources;
  }
  async listSessions():Promise<Array<Record<string,unknown>>> {
    return (await this.request<{sessions:Array<Record<string,unknown>>}>('/v1/sessions')).sessions;
  }
  async revokeAllSessions():Promise<{revoked:number}> {
    return this.request('/v1/sessions/revoke-all','POST',{});
  }
  async logout():Promise<void> {
    await this.request('/v1/sessions/current','DELETE');
  }
  async changePassword(input:{currentPassword:string;newPassword:string}):Promise<Record<string,unknown>> {
    if (typeof input.currentPassword !== 'string' || !input.currentPassword || typeof input.newPassword !== 'string' || !input.newPassword || input.newPassword.length > 128) throw new TypeError('Current and new passwords are required; the new password must not exceed 128 characters.');
    return this.request('/v1/account/password','POST',input);
  }
  async beginMfaEnrollment(method:'totp'|'webauthn'='totp'):Promise<Record<string,unknown>> {
    if (method !== 'totp' && method !== 'webauthn') throw new TypeError('MFA method must be totp or webauthn.');
    return this.request('/v1/mfa/enrollments','POST',{method});
  }
  async confirmMfaEnrollment(input:{challengeId:string;response:string|Record<string,unknown>}):Promise<Record<string,unknown>> {
    if (typeof input.challengeId !== 'string' || !input.challengeId || !input.response) throw new TypeError('MFA enrollment challenge and response are required.');
    return this.request('/v1/mfa/enrollments/confirm','POST',input);
  }
  async beginMfaDisable(method:'totp'|'webauthn'='totp'):Promise<Record<string,unknown>> {
    if (method !== 'totp' && method !== 'webauthn') throw new TypeError('MFA method must be totp or webauthn.');
    return this.request('/v1/mfa/disable/challenges','POST',{method});
  }
  async disableMfa(input:{method:'totp'|'webauthn';response:string|Record<string,unknown>;challengeId?:string}):Promise<Record<string,unknown>> {
    if ((input.method !== 'totp' && input.method !== 'webauthn') || !input.response) throw new TypeError('A valid MFA method and proof are required.');
    return this.request('/v1/mfa/disable','POST',input);
  }
  async updateApplicationScopes(applicationId:string,scopes:string[]):Promise<DiiApplication> {
    if (!/^mdi_app_[a-f0-9]{32}$/.test(applicationId) || !Array.isArray(scopes) || scopes.some(v=>typeof v!=='string'||!v.trim()) || new Set(scopes).size!==scopes.length) throw new TypeError('A valid application ID and unique scopes are required.');
    return (await this.request<{application:DiiApplication}>(`/v1/applications/${applicationId}/scopes`,'PATCH',{scopes})).application;
  }
  async rotateApplicationSecret(applicationId:string):Promise<{application:DiiApplication;clientSecret:string}> {
    if (!/^mdi_app_[a-f0-9]{32}$/.test(applicationId)) throw new TypeError('A valid application ID is required.');
    return this.request(`/v1/applications/${applicationId}/secret/rotate`,'POST',{});
  }
  async revokeApplication(applicationId:string):Promise<void> {
    if (!/^mdi_app_[a-f0-9]{32}$/.test(applicationId)) throw new TypeError('A valid application ID is required.');
    await this.request(`/v1/applications/${applicationId}`,'DELETE');
  }
  async listOrganisationMembers(organisationId:string):Promise<DiiOrganisationMember[]> {
    if (!ORG.test(organisationId)) throw new TypeError('A valid organisation ID is required.');
    return (await this.request<{members:DiiOrganisationMember[]}>(`/v1/organisations/${organisationId}/members`)).members;
  }
  async addOrganisationMember(input:{organisationId:string;identityId:string;role:'admin'|'developer'|'member'}):Promise<DiiOrganisationMember> {
    if (!ORG.test(input.organisationId) || typeof input.identityId!=='string' || !input.identityId.trim() || typeof input.role!=='string' || !input.role.trim()) throw new TypeError('Organisation, identity and role are required.');
    return (await this.request<{membership:DiiOrganisationMember}>(`/v1/organisations/${input.organisationId}/members`,'POST',{identityId:input.identityId,role:input.role})).membership;
  }
  async updateOrganisationMemberRole(input:{organisationId:string;identityId:string;role:'admin'|'developer'|'member'}):Promise<DiiOrganisationMember> {
    if (!ORG.test(input.organisationId) || typeof input.identityId!=='string' || !input.identityId.trim() || typeof input.role!=='string' || !input.role.trim() || input.identityId.includes('/')) throw new TypeError('Valid organisation, identity and role are required.');
    return (await this.request<{membership:DiiOrganisationMember}>(`/v1/organisations/${input.organisationId}/members/${encodeURIComponent(input.identityId)}`,'PATCH',{role:input.role})).membership;
  }
  async removeOrganisationMember(organisationId:string,identityId:string):Promise<void> {
    if (!ORG.test(organisationId) || typeof identityId!=='string' || !identityId.trim() || identityId.includes('/')) throw new TypeError('Valid organisation and identity IDs are required.');
    await this.request(`/v1/organisations/${organisationId}/members/${encodeURIComponent(identityId)}`,'DELETE');
  }
  async listServiceIdentities(organisationId:string):Promise<DiiServiceIdentity[]> {
    if (!ORG.test(organisationId)) throw new TypeError('A valid organisation ID is required.');
    return (await this.request<{serviceIdentities:DiiServiceIdentity[]}>(`/v1/organisations/${organisationId}/service-identities`)).serviceIdentities;
  }
  async createServiceIdentity(input:{organisationId:string;name:string;scopes:string[]}):Promise<DiiServiceIdentityCredential> {
    if (!ORG.test(input.organisationId) || typeof input.name!=='string' || input.name.trim().length<2 || input.name.trim().length>100 || !Array.isArray(input.scopes) || input.scopes.length<1 || input.scopes.length>20 || input.scopes.some(v=>typeof v!=='string'||!v.trim()) || new Set(input.scopes).size!==input.scopes.length) throw new TypeError('Valid organisation, service identity name and unique scopes are required.');
    return this.request(`/v1/organisations/${input.organisationId}/service-identities`,'POST',{name:input.name,scopes:input.scopes});
  }
  async updateServiceIdentityScopes(input:{organisationId:string;serviceIdentityId:string;scopes:string[]}):Promise<DiiServiceIdentity> {
    if (!ORG.test(input.organisationId) || typeof input.serviceIdentityId!=='string' || !input.serviceIdentityId.trim() || input.serviceIdentityId.includes('/') || !Array.isArray(input.scopes) || input.scopes.length<1 || input.scopes.length>20 || input.scopes.some(v=>typeof v!=='string'||!v.trim()) || new Set(input.scopes).size!==input.scopes.length) throw new TypeError('Valid organisation, service identity and 1–20 unique scopes are required.');
    return (await this.request<{serviceIdentity:DiiServiceIdentity}>(`/v1/organisations/${input.organisationId}/service-identities/${encodeURIComponent(input.serviceIdentityId)}/scopes`,'PATCH',{scopes:input.scopes})).serviceIdentity;
  }
  async rotateServiceIdentitySecret(organisationId:string,serviceIdentityId:string):Promise<DiiServiceIdentityCredential> {
    if (!ORG.test(organisationId) || typeof serviceIdentityId!=='string' || !serviceIdentityId.trim() || serviceIdentityId.includes('/')) throw new TypeError('Valid organisation and service identity IDs are required.');
    return this.request(`/v1/organisations/${organisationId}/service-identities/${encodeURIComponent(serviceIdentityId)}/secret/rotate`,'POST',{});
  }
  async revokeServiceIdentity(organisationId:string,serviceIdentityId:string):Promise<void> {
    if (!ORG.test(organisationId) || typeof serviceIdentityId!=='string' || !serviceIdentityId.trim() || serviceIdentityId.includes('/')) throw new TypeError('Valid organisation and service identity IDs are required.');
    await this.request(`/v1/organisations/${organisationId}/service-identities/${encodeURIComponent(serviceIdentityId)}`,'DELETE');
  }
  async decidePermission(organisationId:string,permission:string):Promise<DiiPermissionDecision> {
    if(!ORG.test(organisationId)||typeof permission!=='string'||!permission.trim()) throw new TypeError('Valid organisation ID and permission are required.');
    return (await this.request<{decision:DiiPermissionDecision}>('/v1/authorization/decisions','POST',{organisationId,permission})).decision;
  }
}
