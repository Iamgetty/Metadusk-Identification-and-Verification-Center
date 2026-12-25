const GROUPS = Object.freeze({
  applications: ['create','list','find','authenticate','rotate','revoke','updateScopes'],
  organisations: ['create','find','listForIdentity','membership','members','addMember','updateRole','removeMember'],
  serviceIdentities: ['create','find','authenticate','rotate','revoke','list','updateScopes'],
  federation: ['create','list','find','findByAudience','revoke'],
  oauthState: ['getConsent','saveConsent','createPending','consumePending','createAuthorizationCode','redeemAuthorizationCode','recordIssuedToken','isTokenRevoked','revokeToken','revokeConsent','getAuthorizationCodeChallenge','createRefreshToken','rotateRefreshToken','revokeRefreshToken','listConsents','saveOidcLoginState','consumeOidcLoginState','saveOidcSession','getOidcSession','deleteOidcSession','saveOidcIdentity','getOidcIdentity'],
});

function configuration(env) {
  let base;
  try { base = new URL(env.IDENTITY_CUSTOMER_METADATA_API_URL ?? ''); }
  catch { throw new TypeError('IDENTITY_CUSTOMER_METADATA_API_URL must be a valid HTTPS origin.'); }
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash) {
    throw new TypeError('Customer metadata API must use HTTPS without credentials, query or fragment.');
  }
  const token = env.IDENTITY_CUSTOMER_METADATA_API_TOKEN;
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096) {
    throw new TypeError('IDENTITY_CUSTOMER_METADATA_API_TOKEN must be supplied by the secret manager.');
  }
  return { base, token };
}

export function createCustomerMetadataStore({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const { base, token } = configuration(env);
  const request = async (group, method, args, tenantId) => {
    let response;
    try {
      response = await fetchImpl(new URL('/v1/dii/metadata/' + group + '/' + method, base), {
        method: 'POST',
        headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', accept: 'application/json', 'cache-control': 'no-store' },
        body: JSON.stringify({ tenantId, args }),
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
    } catch { throw new Error('Customer metadata API is unavailable.'); }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Customer metadata API rejected the request.');
    }
    const contentType = response.headers.get('content-type') ?? '';
    if (!/^application\\/json(?:\\s*;|$)/i.test(contentType)) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Customer metadata API returned an invalid content type.');
    }
    const length = response.headers.get('content-length');
    if (length && (!/^\d+$/.test(length) || Number(length) > 262144)) {
      await response.body?.cancel().catch(() => undefined);
      throw new Error('Customer metadata API response exceeded the permitted size.');
    }
    const reader = response.body?.getReader();
    if (!reader) throw new Error('Customer metadata API returned no response body.');
    const chunks = [];
    let size = 0, complete = false;
    try {
      while (true) {
        const {done,value}=await reader.read();
        if(done){complete=true;break;}
        size += value.byteLength;
        if(size>262144){value.fill(0);throw new Error('Customer metadata API response exceeded the permitted size.');}
        chunks.push(value);
      }
      const bytes = Buffer.concat(chunks.map(chunk=>Buffer.from(chunk)),size);
      try {
        const payload=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
        if (!payload || typeof payload !== 'object' || Array.isArray(payload) || payload.ok !== true || payload.tenantId !== tenantId || !Object.hasOwn(payload,'result')) {
          throw new Error('Customer metadata API returned an invalid envelope.');
        }
        return payload.result;
      } finally { bytes.fill(0); }
    } finally {
      if(!complete) try { await reader.cancel(); } catch {}
      for(const chunk of chunks) chunk.fill(0);
      try { reader.releaseLock(); } catch {}
    }
  };
  const provider={contractVersion:'1.1.0',oauthState:{contractVersion:'1.2.0'}};
  for(const [group,methods] of Object.entries(GROUPS)){
    provider[group]={};
    for(const method of methods){
      provider[group][method]=(...args)=>{
        const context=args.pop();
        if(!context || typeof context.tenantId!=='string') throw new TypeError('A tenant context is required.');
        return request(group,method,args,context.tenantId);
      };
    }
  }
  provider.healthCheck=async ({tenantId}={})=>{
    if(typeof tenantId!=='string' || !tenantId) return false;
    try { return (await request('system','health',[],tenantId))?.status==='ready'; }
    catch { return false; }
  };
  provider.cleanupExpired=async context=>request('system','cleanupExpired',[],context.tenantId);
  provider.close=async()=>{};
  return provider;
}
export default createCustomerMetadataStore;
