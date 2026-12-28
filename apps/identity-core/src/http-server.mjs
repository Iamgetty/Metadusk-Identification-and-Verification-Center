import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { ALL_PERMISSIONS } from './permissions.mjs';
import { assertNoDuplicateDiiMasSecurityHeaders } from './dii-mas-http-header-policy.mjs';
const MAX_BODY_BYTES=16*1024;
const MAX_WEBAUTHN_BODY_BYTES=64*1024;
const SESSION_TOKEN_PATTERN=/^[A-Za-z0-9._~-]{40,128}$/;
function send(res,status,body){const payload=JSON.stringify(body);res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','content-length':Buffer.byteLength(payload)});res.end(payload)}
async function readRawBody(req,maxBytes=MAX_BODY_BYTES){const contentType=(req.headers['content-type']??'').split(';');const mediaType=contentType[0].trim().toLowerCase();const charset=contentType[1]?.trim().toLowerCase();if(contentType.length>2||mediaType!=='application/json'||(charset&&charset!=='charset=utf-8')){const e=new Error('A JSON request body is required.');e.status=415;throw e}const chunks=[];let size=0;for await(const chunk of req){size+=chunk.length;if(size>maxBytes){for(const p of chunks)p.fill(0);const e=new Error('Request body is too large.');e.status=413;throw e}chunks.push(Buffer.from(chunk))}if(!size){const e=new Error('Request body is required.');e.status=400;throw e}const body=Buffer.concat(chunks,size);for(const p of chunks)p.fill(0);return body}
function parseJsonBody(body){try{const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));if(!value||typeof value!=='object'||Array.isArray(value))throw Error();return value}catch{const e=new Error('Request body must be a valid JSON object.');e.status=400;throw e}}
async function readBody(req,maxBytes=MAX_BODY_BYTES){const body=await readRawBody(req,maxBytes);try{return parseJsonBody(body)}finally{body.fill(0)}}
function rateLimitSubject(email){if(typeof email!=='string')return null;const normalized=email.trim().toLowerCase();return normalized?'email:'+createHash('sha256').update(normalized,'utf8').digest('hex'):null}
function rateLimitOpaqueSubject(value,purpose){if(typeof value!=='string'||!value)return null;return purpose+':'+createHash('sha256').update(value,'utf8').digest('hex')}
function bearer(req){const m=typeof req.headers.authorization==='string'?/^Bearer ([A-Za-z0-9._~-]{40,128})$/.exec(req.headers.authorization):null;return m?.[1]??null}
function providerRequestContext(req){return{ipAddress:typeof req.socket?.remoteAddress==='string'?req.socket.remoteAddress:null,userAgent:typeof req.headers['user-agent']==='string'?req.headers['user-agent'].slice(0,512):null}}
function cookieSession(req){const raw=req.headers.cookie??'';for(const part of raw.split(';')){const i=part.indexOf('=');if(i>0&&part.slice(0,i).trim()==='__Host-mdi_session'){const value=part.slice(i+1).trim();return SESSION_TOKEN_PATTERN.test(value)?value:null}}return null}
function oauthBearer(req){const m=typeof req.headers.authorization==='string'?/^Bearer ([A-Za-z0-9._-]{40,16384})$/.exec(req.headers.authorization):null;return m?.[1]??null}
async function readForm(req){if((req.headers['content-type']??'').split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded'){const e=new Error('A form-encoded request body is required.');e.status=415;throw e}const chunks=[];let size=0;for await(const chunk of req){size+=chunk.length;if(size>8192){for(const p of chunks)p.fill(0);const e=new Error('Request body is too large.');e.status=413;throw e}chunks.push(Buffer.from(chunk))}const body=Buffer.concat(chunks,size);try{const form=new URLSearchParams(new TextDecoder('utf-8',{fatal:true}).decode(body)),seen=new Set();for(const key of form.keys()){if(seen.has(key)){const e=new Error('Duplicate form parameters are not allowed.');e.status=400;throw e}seen.add(key)}return form}catch(error){if(error?.status)throw error;const e=new Error('Invalid form encoding.');e.status=400;throw e}finally{body.fill(0);for(const p of chunks)p.fill(0)}}
function basicClient(req){
 const header=req.headers.authorization;
 if(typeof header!=='string'||header.length>16_384||!header.startsWith('Basic '))return null;
 const encoded=header.slice(6);
 if(!encoded||encoded.length>16_376||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded))return null;
 let bytes;
 try{
  bytes=Buffer.from(encoded,'base64');
  if(bytes.toString('base64')!==encoded)return null;
  const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes),separator=raw.indexOf(':');
  if(separator<1)return null;
  const decodeFormComponent=value=>decodeURIComponent(value.replace(/\+/g,' '));
  const clientId=decodeFormComponent(raw.slice(0,separator)),clientSecret=decodeFormComponent(raw.slice(separator+1));
  if(!clientId||!clientSecret||/[\u0000-\u001f\u007f]/.test(clientId)||/[\u0000-\u001f\u007f]/.test(clientSecret))return null;
  return{clientId,clientSecret};
 }catch{return null}finally{bytes?.fill(0)}
}
const OAUTH_ERROR_DESCRIPTIONS = Object.freeze({
  INVALID_CLIENT: 'Client authentication failed.',
  UNAUTHORIZED_CLIENT: 'The client is not authorized to use this grant.',
  INVALID_SCOPE: 'Requested scopes exceed the client grant.',
  INVALID_AUDIENCE: 'Requested audience is not allowed.',
  INVALID_REDIRECT_URI: 'The redirect URI is invalid.',
  INVALID_STATE: 'The authorization state is invalid.',
  INVALID_NONCE: 'The authorization nonce is invalid.',
  INVALID_PKCE: 'The proof-key challenge is invalid.',
  INVALID_GRANT: 'The authorization grant is invalid or expired.',
  INVALID_IDENTITY: 'The authenticated identity is invalid.',
  INVALID_CONSENT: 'The requested consent is invalid.',
  INVALID_TOKEN: 'The supplied token is invalid.',
  INVALID_TOKEN_TYPE: 'The supplied token type is not supported.',
  INVALID_TARGET: 'The requested token target is not allowed.',
  INVALID_RESOURCE_NAME: 'The resource name is invalid.',
  INVALID_RESOURCE_AUDIENCE: 'The resource audience is invalid.',
  INVALID_RESOURCE_OWNER: 'The resource owner is invalid.',
  INVALID_RESOURCE_CLIENTS: 'The resource client configuration is invalid.',
  INVALID_RESOURCE_SCOPES: 'The resource scopes are invalid.',
  RESOURCE_AUDIENCE_EXISTS: 'A resource with this audience already exists.',
});
const denied=(res)=>send(res,403,{error:{code:'forbidden',message:'The identity does not have permission to perform this action.'}});

function isLegacyMasCredentialRoute(method, path) {
  if (method === 'POST' && [
    '/v1/identities', '/v1/sessions', '/v1/sessions/mfa', '/v1/sessions/mfa/verify',
    '/v1/sessions/revoke-all', '/v1/account/password',
    '/v1/account-recovery/requests', '/v1/account-recovery/complete',
    '/v1/account-deletion/cancel', '/v1/account-deletion/requests',
    '/v1/email-verification/requests', '/v1/email-verification/complete',
    '/v1/mfa/enrollments', '/v1/mfa/enrollments/confirm',
    '/v1/mfa/disable/challenges', '/v1/mfa/disable', '/v1/oidc/authorize',
  ].includes(path)) return true;

  if (method === 'GET' && (
    path === '/v1/oidc/callback' ||
    path === '/v1/sessions' ||
    /^\/v1\/organisations\/[^/]+\/security\/members\/[^/]+\/sessions$/.test(path)
  )) return true;

  if (method === 'DELETE' && (
    path === '/v1/sessions/current' ||
    /^\/v1\/sessions\/[^/]+$/.test(path) ||
    /^\/v1\/organisations\/[^/]+\/security\/members\/[^/]+\/sessions\/[^/]+$/.test(path)
  )) return true;

  return false;
}
export function createIdentityHttpServer({identityService,authenticationService,diiMasRegistrationHttpAdapter=null,accountSecurityService,accountDeletionService,accountSecurityRateLimiter,oidcLoginProvider=null,readinessCheck=async()=>true,applicationRegistry,organisationRegistry,organisationService,serviceIdentityRegistry,authorizationService,authorizationPolicyRegistry=null,oauthServer,oidcServer,awsWorkloadOidc,federationRegistry,federationService,capabilityDocument=null,disableLegacyPasswordFlows=false,disableLegacyTokenFlows=false,diiFirstPartyMetadataOnly=false,logger=()=>{}}){
 if(!identityService||!authenticationService)throw new TypeError('Identity services are required.');
 if(typeof logger!=='function')throw new TypeError('HTTP request logger must be a function.');
 const authorize=async(identityId,orgId,permission)=>Boolean(authorizationService&&(await authorizationService.decide({identityId,organisationId:orgId,permission})).allowed);
 const handler=async(req,res)=>{
 const method=req.method??'GET',requestUrl=new URL(req.url??'/','http://localhost'),path=requestUrl.pathname;
 const requestId=randomUUID(),started=performance.now();
 res.setHeader('x-request-id',requestId);
 res.once('finish',()=>{try{logger({event:'http_request',requestId,method:String(method).slice(0,16),statusCode:res.statusCode,durationMs:Math.max(0,Math.round(performance.now()-started))})}catch{}});
 const limitAccountSecurity=async(action,subject=null)=>{if(typeof accountSecurityRateLimiter!=='function')return true;try{const allowed=await accountSecurityRateLimiter({action,subject,requestContext:providerRequestContext(req)});if(allowed===true)return true;send(res,429,{error:{code:'rate_limited',message:'Too many account-security requests. Please try again later.'}});return false}catch{send(res,503,{error:{code:'security_control_unavailable',message:'Account-security protection is temporarily unavailable.'}});return false}};
 try{
  if(disableLegacyTokenFlows&&((method==='POST'&&['/oauth2/token','/oauth2/revoke','/oauth2/introspect','/oauth2/authorize','/oauth2/consent','/oauth2/consent/revoke','/oauth2/federation/revoke'].includes(path))||(method==='GET'&&['/.well-known/oauth-authorization-server','/.well-known/openid-configuration','/oauth2/authorize','/oauth2/consents','/oauth2/userinfo','/oauth2/jwks'].includes(path))||(method==='POST'&&path==='/oauth2/userinfo')))return send(res,410,{error:{code:'token_authority_moved',message:'DII legacy OAuth/OIDC token operations are disabled pending the MAS token integration.'}});
  if(disableLegacyPasswordFlows&&isLegacyMasCredentialRoute(method,path))return send(res,410,{error:{code:'credential_authority_moved',message:'Authentication credentials, authenticators, recovery and sessions are managed by Metadusk Authentication System.'}});
  if(method==='GET'&&path==='/.well-known/dii-capabilities'){if(!capabilityDocument)return send(res,503,{error:{code:'capability_discovery_unavailable',message:'Runtime capability discovery is unavailable.'}});return send(res,200,capabilityDocument)}
  if(awsWorkloadOidc&&method==='GET'&&path===awsWorkloadOidc.discoveryPath)return send(res,200,awsWorkloadOidc.metadata());
  if(awsWorkloadOidc&&method==='GET'&&path===awsWorkloadOidc.jwksPath)return send(res,200,awsWorkloadOidc.jwks());
  if(awsWorkloadOidc&&method==='POST'&&path===awsWorkloadOidc.tokenPath){
    const body=await readBody(req);
    if(Object.keys(body).some(key=>key!=='grant_type')||body.grant_type!=='client_credentials')
      return send(res,400,{error:{code:'invalid_grant',message:'The workload token grant is invalid.'}});
    return send(res,200,await awsWorkloadOidc.issueToken(req.headers['cf-access-jwt-assertion']));
  }
  if(method==='GET'&&path==='/oauth2/jwks'){const keyStores=[oauthServer?.keys,oidcServer?.keys,federationService?.keys].filter(Boolean);if(!keyStores.length)return send(res,404,{error:{code:'not_found',message:'The signing-key endpoint is not configured.'}});const keysById=new Map();for(const store of keyStores){for(const jwk of store.jwks().keys??[]){const fingerprint=[jwk.kty,jwk.crv,jwk.x,jwk.alg??'',jwk.use??''].join(':');const prior=keysById.get(jwk.kid);if(prior&&prior.fingerprint!==fingerprint)return send(res,503,{error:{code:'signing_key_configuration_conflict',message:'The signing-key configuration is temporarily unavailable.'}});keysById.set(jwk.kid,{fingerprint,jwk})}}return send(res,200,{keys:[...keysById.values()].map(value=>value.jwk)})}
  if(method==='GET'&&path==='/.well-known/oauth-authorization-server'){
   const grants=[...(oidcServer?['authorization_code','refresh_token']:[]),...(oauthServer?['client_credentials']:[]),...(federationService?['urn:ietf:params:oauth:grant-type:token-exchange']:[])];
   const metadata={...(oauthServer?.metadata()??{}),...(oidcServer?.metadata()??{}),...(federationService?.metadata()??{}),grant_types_supported:grants};
   if(oidcServer){metadata.response_types_supported=['code'];metadata.code_challenge_methods_supported=['S256']}
   return send(res,200,metadata);
  }
  if(method==='GET'&&path==='/.well-known/openid-configuration'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});return send(res,200,oidcServer.metadata())}
  if((method==='GET'||method==='POST')&&path==='/oauth2/userinfo'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});const access=oauthBearer(req);if(!access)return send(res,401,{error:{error:'invalid_token'}});return send(res,200,await oidcServer.userInfo(access))}
  if(method==='POST'&&['/oauth2/token','/oauth2/revoke','/oauth2/introspect'].includes(path)){
   const form=await readForm(req),credentials=basicClient(req);
   if(path==='/oauth2/token'){
    if(form.get('grant_type')==='urn:ietf:params:oauth:grant-type:token-exchange'){if(!credentials||!federationService)return send(res,401,{error:{error:'invalid_client'}});return send(res,200,await federationService.exchange({clientId:credentials.clientId,clientSecret:credentials.clientSecret,subjectToken:form.get('subject_token')??'',subjectTokenType:form.get('subject_token_type')??'',requestedTokenType:form.get('requested_token_type')??'',audience:form.get('audience')??'',scope:form.get('scope')??''}))}
    if(form.get('grant_type')==='authorization_code'){if(!oidcServer)return send(res,400,{error:{error:'unsupported_grant_type'}});const clientId=credentials?.clientId??form.get('client_id');if(!clientId)return send(res,401,{error:{error:'invalid_client'}});return send(res,200,await oidcServer.exchangeCode({code:form.get('code')??'',clientId,clientSecret:credentials?.clientSecret,redirectUri:form.get('redirect_uri')??'',codeVerifier:form.get('code_verifier')??''}))}
    if(form.get('grant_type')==='refresh_token'){
     if(!oidcServer)return send(res,400,{error:{error:'unsupported_grant_type'}});
     const clientId=credentials?.clientId??form.get('client_id');
     if(!clientId||credentials&&form.get('client_id')&&form.get('client_id')!==credentials.clientId)return send(res,401,{error:{error:'invalid_client'}});
     return send(res,200,await oidcServer.exchangeRefreshToken({refreshToken:form.get('refresh_token')??'',clientId,clientSecret:credentials?.clientSecret,scope:form.get('scope')??undefined}));
    }
    if(form.get('grant_type')!=='client_credentials')return send(res,400,{error:{error:'unsupported_grant_type'}});
    if(!oauthServer)return send(res,400,{error:{error:'unsupported_grant_type'}});
    if(!credentials)return send(res,401,{error:{error:'invalid_client',error_description:'Confidential client authentication is required.'}});
    return send(res,200,await oauthServer.issueClientCredentials({clientId:credentials.clientId,clientSecret:credentials.clientSecret,scope:form.get('scope')??'',audience:form.get('audience')??undefined}));
   }
   const value=form.get('token')??'';
   if(path==='/oauth2/revoke'){
    const clientId=credentials?.clientId??form.get('client_id');if(!clientId)return send(res,401,{error:{error:'invalid_client'}});
    const app=await applicationRegistry.find(clientId),service=await serviceIdentityRegistry?.find(clientId);
    const appAuthenticated=Boolean(app&&app.status==='active'&&(app.type==='public'?!credentials:await applicationRegistry.authenticate(clientId,credentials?.clientSecret)));
    const serviceAuthenticated=Boolean(service&&service.status==='active'&&serviceIdentityRegistry&&credentials&&await serviceIdentityRegistry.authenticate(clientId,credentials.clientSecret));
    if(!appAuthenticated&&!serviceAuthenticated)return send(res,401,{error:{error:'invalid_client'}});
    if(oidcServer)await oidcServer.revoke(value,clientId);
    if(oauthServer&&(serviceAuthenticated||app?.type==='confidential'))await oauthServer.revokeAsync(value,clientId);
    return send(res,200,{});
   }
   if(!credentials||!oauthServer)return send(res,401,{error:{error:'invalid_client',error_description:'Confidential client authentication is required.'}});
   const authenticated=await applicationRegistry.authenticate(credentials.clientId,credentials.clientSecret);
   const serviceAuthenticated=await serviceIdentityRegistry?.authenticate(credentials.clientId,credentials.clientSecret);
   if(!authenticated&&!serviceAuthenticated)return send(res,401,{error:{error:'invalid_client',error_description:'Client authentication failed.'}});
   return send(res,200,await oauthServer.introspectAsync(value,credentials.clientId));
  }
  if(method==='GET'&&path==='/oauth2/authorize'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});
   const queryKeys=new Set();for(const key of requestUrl.searchParams.keys()){if(queryKeys.has(key))return send(res,400,{error:{error:'invalid_request',error_description:'Duplicate authorization parameters are not allowed.'}});queryKeys.add(key)}
   if(requestUrl.searchParams.get('response_type')!=='code')return send(res,400,{error:{error:'unsupported_response_type'}});
   const session=cookieSession(req);if(!session)return send(res,401,{error:{code:'login_required',message:'An authenticated identity session is required.'}});
   const auth=await authenticationService.authenticate(session,providerRequestContext(req));if(!auth)return send(res,401,{error:{code:'login_required',message:'The identity session is invalid or expired.'}});
   const result=await oidcServer.beginAuthorization({identityId:auth.identity.id,authTime:auth.authTime,clientId:requestUrl.searchParams.get('client_id'),redirectUri:requestUrl.searchParams.get('redirect_uri'),scope:requestUrl.searchParams.get('scope')??'openid',state:requestUrl.searchParams.get('state'),nonce:requestUrl.searchParams.get('nonce'),codeChallenge:requestUrl.searchParams.get('code_challenge'),codeChallengeMethod:requestUrl.searchParams.get('code_challenge_method')});
   if(result.redirect_url){res.writeHead(302,{location:result.redirect_url,'cache-control':'no-store','referrer-policy':'no-referrer'});res.end();return}
   return send(res,200,result);
  }
  if(method==='POST'&&path==='/oauth2/authorize'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});const session=bearer(req);if(!session)return send(res,401,{error:{code:'unauthorized',message:'A signed-in identity session is required.'}});const auth=await authenticationService.authenticate(session,providerRequestContext(req));if(!auth)return send(res,401,{error:{code:'unauthorized',message:'The identity session is invalid or expired.'}});return send(res,200,await oidcServer.beginAuthorization({...await readBody(req),identityId:auth.identity.id,authTime:auth.authTime}))}
  if(method==='POST'&&path==='/oauth2/consent'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});const session=bearer(req);if(!session)return send(res,401,{error:{code:'unauthorized',message:'A signed-in identity session is required.'}});const auth=await authenticationService.authenticate(session,providerRequestContext(req));if(!auth)return send(res,401,{error:{code:'unauthorized',message:'The identity session is invalid or expired.'}});return send(res,200,await oidcServer.completeConsent({...await readBody(req),identityId:auth.identity.id}))}
  if(method==='GET'&&path==='/oauth2/consents'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});const session=bearer(req);if(!session)return send(res,401,{error:{code:'unauthorized',message:'A signed-in identity session is required.'}});const auth=await authenticationService.authenticate(session,providerRequestContext(req));if(!auth)return send(res,401,{error:{code:'unauthorized',message:'The identity session is invalid or expired.'}});return send(res,200,{consents:await oidcServer.listConsents(auth.identity.id)})}
  if(method==='POST'&&path==='/oauth2/consent/revoke'){if(!oidcServer)return send(res,404,{error:{code:'not_found',message:'OpenID Connect is not configured.'}});const session=bearer(req);if(!session)return send(res,401,{error:{code:'unauthorized',message:'A signed-in identity session is required.'}});const auth=await authenticationService.authenticate(session,providerRequestContext(req));if(!auth)return send(res,401,{error:{code:'unauthorized',message:'The identity session is invalid or expired.'}});const body=await readBody(req);return send(res,200,{revoked:await oidcServer.revokeConsent(auth.identity.id,body.clientId)})}
  if(method==='POST'&&path==='/oauth2/federation/revoke'&&federationService){const form=await readForm(req),credentials=basicClient(req);if(!credentials||!await applicationRegistry.authenticate(credentials.clientId,credentials.clientSecret))return send(res,401,{error:{error:'invalid_client'}});return send(res,200,{revoked:await federationService.revokeAsync(form.get('token')??'',credentials.clientId)})}
  if(method==='POST'&&path==='/v1/account-recovery/requests'){const b=await readBody(req);if(!await limitAccountSecurity('password_reset_request',rateLimitSubject(b.email)))return;if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Account recovery is not configured.'}});return send(res,202,await accountSecurityService.requestPasswordReset(b.email));}
  if(method==='POST'&&path==='/v1/account-recovery/complete'){const b=await readBody(req);if(!await limitAccountSecurity('password_reset_complete',rateLimitOpaqueSubject(b.token,'password-reset-token')))return;if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Account recovery is not configured.'}});return send(res,200,await accountSecurityService.completePasswordReset(b.token,b.newPassword));}
  if (method === 'POST' && (path === '/v1/sessions/mfa' || path === '/v1/sessions/mfa/verify')) {
    const body = await readBody(req,MAX_WEBAUTHN_BODY_BYTES);
    const challengeSubject = rateLimitOpaqueSubject(body.challengeToken, 'mfa-login-challenge');
    if (!(await limitAccountSecurity('mfa_login', challengeSubject))) return;
    const session = await authenticationService.completeMfaLogin({ challengeToken: body.challengeToken, method: body.method ?? 'totp', response: body.response ?? body.code }, providerRequestContext(req));
    if (!session) return send(res, 401, { error: { code: 'invalid_mfa_response', message: 'The MFA challenge or code is invalid or expired.' } });
    const maxAge = Math.max(0, Math.min(31536000, Math.floor((Date.parse(session.expiresAt) - Date.now()) / 1000)));
    if (!SESSION_TOKEN_PATTERN.test(session.token) || !Number.isFinite(maxAge) || maxAge < 1) {
      throw Object.assign(new Error('Identity provider returned an invalid session.'), { status: 502, code: 'INVALID_CUSTOMER_SESSION' });
    }
    res.setHeader('set-cookie', '__Host-mdi_session=' + session.token + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + maxAge);
    return send(res, 201, { session: { token: session.token, expiresAt: session.expiresAt }, identity: session.identity });
  }
  if (method === 'POST' && path === '/v1/email-verification/complete') {
    const body = await readBody(req);
    if (!(await limitAccountSecurity('email_verification_complete', rateLimitOpaqueSubject(body.token, 'email-verification-token')))) return;
    if (!accountSecurityService) return send(res, 501, { error: { code: 'capability_not_configured', message: 'Email verification is not configured.' } });
    return send(res, 200, await accountSecurityService.completeEmailVerification(body.token));
  }
  if(method==='GET'&&path==='/health/live')return send(res,200,{status:'ok',service:'metadusk-identity-core'});
  if(method==='GET'&&path==='/health/ready'){let ready=false;try{ready=(await readinessCheck())===true;}catch{}return ready?send(res,200,{status:'ready',service:'metadusk-identity-core'}):send(res,503,{status:'not_ready',service:'metadusk-identity-core'});}
  if(method==='POST'&&path==='/v1/mas/identities'){
   if(!diiMasRegistrationHttpAdapter)return send(res,503,{error:{code:'registration_not_configured',message:'MAS registration is not configured.'}});
   if(typeof diiMasRegistrationHttpAdapter.authenticateTransport!=='function'||typeof diiMasRegistrationHttpAdapter.verifySignedRequest!=='function'||typeof diiMasRegistrationHttpAdapter.registerIdentity!=='function'||typeof diiMasRegistrationHttpAdapter.signResponse!=='function')return send(res,503,{error:{code:'registration_not_configured',message:'MAS registration is not configured.'}});
   const socket=req.socket;const peerCertificate=socket?.encrypted===true&&typeof socket.getPeerCertificate==='function'?socket.getPeerCertificate(true):null;const requestContext={method:req.method,requestTarget:req.url,authority:typeof req.headers.host==='string'?req.headers.host:null,headers:req.headers,rawHeaders:Array.isArray(req.rawHeaders)?Object.freeze([...req.rawHeaders]):Object.freeze([]),remoteAddress:typeof socket?.remoteAddress==='string'?socket.remoteAddress:null,transport:{encrypted:socket?.encrypted===true,authorized:socket?.authorized===true,authorizationError:socket?.authorizationError??null,peerCertificate:peerCertificate&&Object.keys(peerCertificate).length?peerCertificate:null}};
   await diiMasRegistrationHttpAdapter.authenticateTransport(requestContext);
   try{assertNoDuplicateDiiMasSecurityHeaders(requestContext.rawHeaders)}catch(error){req.resume();throw error}
   const rawBody=await readRawBody(req);
   try{
    const trustedCaller=await diiMasRegistrationHttpAdapter.verifySignedRequest({requestContext,rawBody});
    const request=parseJsonBody(rawBody);
    const result=await diiMasRegistrationHttpAdapter.registerIdentity({trustedCaller,request});
    const responseStatus=result.status==='created'?201:result.status==='already_processed'?200:result.status==='conflict'?409:result.status==='rejected'?400:null;
    if(responseStatus===null)throw Object.assign(new Error('DII registration result is invalid.'),{code:'DII_REGISTRATION_INVALID_RESULT'});
    const responseBody=Buffer.from(JSON.stringify({registration:result}),'utf8');
    const responseHeaders=await diiMasRegistrationHttpAdapter.signResponse({requestContext,status:responseStatus,body:responseBody});
    res.writeHead(responseStatus,{...responseHeaders,'content-length':responseBody.length,'x-content-type-options':'nosniff'});
    res.end(responseBody);
    return;
   }finally{rawBody.fill(0)}
  }
  if(method==='POST'&&path==='/v1/identities'){const body=await readBody(req);if(!await limitAccountSecurity('identity_registration',rateLimitSubject(body.email)))return;const identity=await identityService.register(body);let emailVerification={status:'not_configured',retryable:false};if(accountSecurityService){try{await accountSecurityService.requestEmailVerification(identity.id);emailVerification={status:'sent',retryable:false}}catch(error){if(error?.code!=='ACCOUNT_SECURITY_UNAVAILABLE')throw error;emailVerification={status:'temporarily_unavailable',retryable:true}}}return send(res,201,{identity,emailVerification});}
  if(method==='POST'&&path==='/v1/oidc/authorize'){
    if(!oidcLoginProvider)return send(res,501,{error:{code:'capability_not_configured',message:'OIDC login is not configured.'}});
    const body=await readBody(req);
    if(Object.keys(body).some(key=>key!=='scope')||body.scope!==undefined&&typeof body.scope!=='string')
      return send(res,400,{error:{code:'invalid_oidc_request',message:'Only an optional scope string is accepted.'}});
    const result=await oidcLoginProvider.beginLogin({scope:body.scope});
    return send(res,200,{authorizationUrl:result.authorizationUrl,expiresIn:result.expiresIn});
  }
  if(method==='GET'&&path==='/v1/oidc/callback'){
    if(!oidcLoginProvider)return send(res,501,{error:{code:'capability_not_configured',message:'OIDC login is not configured.'}});
    const codes=requestUrl.searchParams.getAll('code'),states=requestUrl.searchParams.getAll('state');
    if(codes.length!==1||states.length!==1||requestUrl.searchParams.has('error'))
      return send(res,400,{error:{code:'invalid_oidc_callback',message:'A valid OIDC authorization callback is required.'}});
    const session=await oidcLoginProvider.completeLogin({code:codes[0],state:states[0]});
    const maxAge=Math.max(0,Math.min(86400,Math.floor((Date.parse(session.expiresAt)-Date.now())/1000)));
    if(!SESSION_TOKEN_PATTERN.test(session.sessionToken)||!Number.isFinite(maxAge)||maxAge<1||!session.identity)
      throw Object.assign(new Error('OIDC provider returned an invalid customer session.'),{status:502,code:'INVALID_CUSTOMER_SESSION'});
    res.setHeader('set-cookie','__Host-mdi_session='+session.sessionToken+'; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age='+maxAge);
    return send(res,201,{session:{expiresAt:session.expiresAt},identity:session.identity});
  }
  if(method==='POST'&&path==='/v1/sessions'&&oidcLoginProvider)
    return send(res,409,{error:{code:'oidc_authorization_required',message:'Use the OIDC authorization-code flow; password login is disabled for this provider.'}});
  if(method==='POST'&&path==='/v1/sessions'){const credentials=await readBody(req);if(!await limitAccountSecurity('authentication_login',rateLimitSubject(credentials.email)))return;const s=await authenticationService.login(credentials,providerRequestContext(req));if(s.requiresTwoFactor===true){if(typeof s.challengeToken!=='string'||!SESSION_TOKEN_PATTERN.test(s.challengeToken)||typeof s.expiresAt!=='string'||!Number.isFinite(Date.parse(s.expiresAt))||Date.parse(s.expiresAt)<=Date.now())throw Object.assign(new Error('Identity provider returned an invalid MFA challenge.'),{status:502,code:'INVALID_CUSTOMER_MFA_CHALLENGE'});return send(res,202,{requiresTwoFactor:true,challengeToken:s.challengeToken,expiresAt:s.expiresAt});}if(s.mfaRequired===true)return send(res,202,{mfaRequired:true,challengeToken:s.challengeToken,expiresIn:s.expiresIn});const maxAge=Math.max(0,Math.min(31536000,Math.floor((Date.parse(s.expiresAt)-Date.now())/1000)));if(!SESSION_TOKEN_PATTERN.test(s.token)||!Number.isFinite(maxAge)||maxAge<1)throw Object.assign(new Error('Identity provider returned an invalid session.'),{status:502,code:'INVALID_CUSTOMER_SESSION'});res.setHeader('set-cookie','__Host-mdi_session='+s.token+'; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age='+maxAge);return send(res,201,{session:{token:s.token,expiresAt:s.expiresAt},identity:s.identity})}
  if(method==='POST'&&path==='/v1/account-deletion/cancel'){
    const body=await readBody(req,MAX_WEBAUTHN_BODY_BYTES);
    if(!await limitAccountSecurity('account_deletion_cancel',rateLimitSubject(body.email)))return;
    if(Object.keys(body).some(key=>!['email','password','mfaCode','mfaResponse','mfaMethod'].includes(key))||
       typeof body.email!=='string'||typeof body.password!=='string'||body.password.length<12||body.password.length>128||
       body.mfaCode!==undefined&&typeof body.mfaCode!=='string'||
       body.mfaMethod!==undefined&&!['totp','webauthn'].includes(body.mfaMethod)||
       body.mfaResponse!==undefined&&(!body.mfaResponse||typeof body.mfaResponse!=='object'||Array.isArray(body.mfaResponse)))
      return send(res,400,{error:{code:'invalid_deletion_recovery',message:'Valid account recovery details are required.'}});
    if(!accountDeletionService)return send(res,501,{error:{code:'capability_not_configured',message:'Account deletion recovery is not configured.'}});
    const recovered=await authenticationService.cancelPendingDeletion({...body,requestId});
    const maxAge=Math.max(0,Math.min(31536000,Math.floor((Date.parse(recovered.expiresAt)-Date.now())/1000)));
    if(!SESSION_TOKEN_PATTERN.test(recovered.token)||!Number.isFinite(maxAge)||maxAge<1)
      throw Object.assign(new Error('Identity provider returned an invalid recovery session.'),{status:502,code:'INVALID_CUSTOMER_SESSION'});
    res.setHeader('set-cookie','__Host-mdi_session='+recovered.token+'; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age='+maxAge);
    return send(res,200,{identity:recovered.identity,session:{token:recovered.token,expiresAt:recovered.expiresAt}});
  }
  const token=bearer(req)??(method==='POST'&&path==='/v1/authorization/decisions'?oauthBearer(req):null);if(!token)return send(res,401,{error:{code:'unauthorized',message:'A valid bearer session is required.'}});
  if(method==='DELETE'&&path==='/v1/sessions/current'){await authenticationService.logout(token,providerRequestContext(req));res.setHeader('set-cookie','__Host-mdi_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');return send(res,204,{})}
  if(method==='POST'&&path==='/v1/authorization/decisions'&&oauthServer){
   const serviceClaims=await oauthServer.validateAsync(token);
   if(serviceClaims?.token_use==='service_access'){
    const body=await readBody(req);
    if(body.organisationId!==serviceClaims.organisation_id||body.serviceIdentityId&&body.serviceIdentityId!==serviceClaims.sub)return denied(res);
    const decision=await authorizationService.decide({serviceIdentityId:serviceClaims.sub,organisationId:body.organisationId,permission:body.permission});
    return send(res,200,{decision});
   }
  }
  const auth=await authenticationService.authenticate(token,providerRequestContext(req));if(!auth)return send(res,401,{error:{code:'unauthorized',message:'The session is invalid or expired.'}});
  const actor=auth.identity.id;
  if(method==='POST'&&path==='/v1/account-deletion/requests'){
    if(!await limitAccountSecurity('account_deletion_request',actor))return;
    if(!accountDeletionService)return send(res,501,{error:{code:'capability_not_configured',message:'Account deletion is not configured by this identity provider.'}});
    const authenticatedAt=Date.parse(auth.authTime);
    if(!Number.isFinite(authenticatedAt)||Date.now()-authenticatedAt>10*60*1000||authenticatedAt>Date.now()+60*1000)
      return send(res, 401, {error:{code:'recent_authentication_required',message:'Sign in again before requesting account deletion.'}});
    const body=await readBody(req,MAX_WEBAUTHN_BODY_BYTES);
    if(Object.keys(body).some(key=>!['confirmation','mfaCode','mfaResponse','mfaMethod'].includes(key))||body.confirmation!=='DELETE MY ACCOUNT'||
       body.mfaCode!==undefined&&typeof body.mfaCode!=='string'||
       body.mfaMethod!==undefined&&!['totp','webauthn'].includes(body.mfaMethod)||
       body.mfaResponse!==undefined&&(!body.mfaResponse||typeof body.mfaResponse!=='object'||Array.isArray(body.mfaResponse)))
      return send(res,400,{error:{code:'explicit_confirmation_required',message:'Submit the exact confirmation phrase to request account deletion.'}});
    if(!accountSecurityService||typeof accountSecurityService.verifyCurrentMfa!=='function')
      return send(res,501,{error:{code:'mfa_confirmation_unavailable',message:'Account deletion confirmation is not fully configured.'}});
    const mfa=await accountSecurityService.verifyCurrentMfa(actor,body.mfaResponse??body.mfaCode,body.mfaMethod??'totp');
    if(!mfa.verified)
      return send(res,401,{error:{code:'mfa_confirmation_required',message:'A current, unused authenticator code is required when MFA is enabled.'}});
    const result=await accountDeletionService.request(actor,{requestId});
    res.setHeader('set-cookie','__Host-mdi_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');
    return send(res,202,{deletion:result});
  }
  if(method==='POST'&&path==='/v1/email-verification/requests'){if(!await limitAccountSecurity('email_verification_request',actor))return;if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Email verification is not configured.'}});return send(res,202,await accountSecurityService.requestEmailVerification(actor));}
  if(method==='GET'&&path==='/v1/sessions'){if(!await limitAccountSecurity('session_list',actor))return;if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Session management is not configured.'}});return send(res,200,{sessions:await accountSecurityService.listSessions(actor)})}
  let sm=/^\/v1\/sessions\/([^/]+)$/.exec(path);if(sm&&method==='DELETE'){if(!await limitAccountSecurity('session_revoke',actor))return;if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Session management is not configured.'}});return send(res,200,await accountSecurityService.revokeSession(actor,sm[1]))}
  let organisationSessions=/^\/v1\/organisations\/([^/]+)\/security\/members\/([^/]+)\/sessions$/.exec(path);
  if(organisationSessions&&method==='GET'){
    const [,organisationId,targetIdentityId]=organisationSessions;
    if(!await authorize(actor,organisationId,'sessions:read'))return denied(res);
    if(actor!==targetIdentityId&&!await authorize(actor,organisationId,'security:manage'))return denied(res);
    const membership=await organisationRegistry.membership(organisationId,targetIdentityId);
    if(!membership||membership.status!=='active')return send(res,404,{error:{code:'membership_not_found',message:'Active organisation membership was not found.'}});
    if(!await limitAccountSecurity('organisation_session_list',actor))return;
    if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Session management is not configured.'}});
    return send(res,200,{sessions:await accountSecurityService.listSessions(targetIdentityId)});
  }
  let organisationSession=/^\/v1\/organisations\/([^/]+)\/security\/members\/([^/]+)\/sessions\/([^/]+)$/.exec(path);
  if(organisationSession&&method==='DELETE'){
    const [,organisationId,targetIdentityId,sessionId]=organisationSession;
    if(!await authorize(actor,organisationId,'sessions:revoke'))return denied(res);
    const membership=await organisationRegistry.membership(organisationId,targetIdentityId);
    if(!membership||membership.status!=='active')return send(res,404,{error:{code:'membership_not_found',message:'Active organisation membership was not found.'}});
    if(!await limitAccountSecurity('organisation_session_revoke',actor))return;
    if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'Session management is not configured.'}});
    return send(res,200,await accountSecurityService.revokeSession(targetIdentityId,sessionId));
  }
  if(method==='POST'&&path==='/v1/sessions/revoke-all'){if(!await limitAccountSecurity('session_revoke_all',actor))return;if(!accountSecurityService||typeof accountSecurityService.revokeAllSessions!=='function')return send(res,501,{error:{code:'capability_not_configured',message:'All-session revocation is not configured by this identity provider.'}});return send(res,200,await accountSecurityService.revokeAllSessions(actor))}
  if(method==='POST'&&path==='/v1/account/password'){if(!await limitAccountSecurity('password_change',actor))return;if(!accountSecurityService||typeof accountSecurityService.changePassword!=='function')return send(res,501,{error:{code:'capability_not_configured',message:'Password management is not configured by this identity provider.'}});const b=await readBody(req);return send(res,200,await accountSecurityService.changePassword(actor,b.currentPassword,b.newPassword))}
  if(method==='POST'&&path==='/v1/mfa/enrollments'){if(!await limitAccountSecurity('mfa_enrollment_begin',actor))return;const b=await readBody(req);if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'MFA is not configured.'}});return send(res,201,await accountSecurityService.beginMfaEnrollment(actor,b.method))}
  if(method==='POST'&&path==='/v1/mfa/enrollments/confirm'){if(!await limitAccountSecurity('mfa_enrollment_confirm',actor))return;const b=await readBody(req,MAX_WEBAUTHN_BODY_BYTES);if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'MFA is not configured.'}});return send(res,200,await accountSecurityService.confirmMfaEnrollment(actor,b.challengeId,b.response??b.code))}
  if(method==='POST'&&path==='/v1/mfa/disable/challenges'){if(!await limitAccountSecurity('mfa_disable_challenge',actor))return;const b=await readBody(req);if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'MFA is not configured.'}});return send(res,200,await accountSecurityService.beginMfaDisable(actor,b.method))}
  if(method==='POST'&&path==='/v1/mfa/disable'){if(!await limitAccountSecurity('mfa_disable',actor))return;const b=await readBody(req,MAX_WEBAUTHN_BODY_BYTES);if(!accountSecurityService)return send(res,501,{error:{code:'capability_not_configured',message:'MFA is not configured.'}});return send(res,200,await accountSecurityService.disableMfa(actor,b.method,b.response??b.code,b.challengeId))}
  if(method==='GET'&&path==='/v1/identities/me')return send(res,200,{identity:auth.identity});
  if(method==='PATCH'&&path==='/v1/identities/me'){const b=await readBody(req);if(Object.keys(b).some(k=>k!=='displayName'))return send(res,400,{error:{code:'invalid_profile',message:'Only displayName can be updated.'}});return send(res,200,{identity:await identityService.updateProfile(actor,b)})}
  if(method==='GET'&&path==='/v1/authorization/catalogue')return send(res,200,authorizationService.catalogue());
  if(method==='POST'&&path==='/v1/authorization/decisions'){const b=await readBody(req);if(b.subjectIdentityId&&b.subjectIdentityId!==actor)return denied(res);const decision=await authorizationService.decide({identityId:actor,organisationId:b.organisationId,permission:b.permission});return send(res,200,{decision})}
  if(method==='POST'&&path==='/v1/federation/resources'&&federationService){const b=await readBody(req);const resource=await federationService.createResource({ownerIdentityId:actor,name:b.name,audience:b.audience,clientIds:b.clientIds,scopes:b.scopes});return send(res,201,{resource})}
  if(method==='GET'&&path==='/v1/federation/resources'&&federationRegistry)return send(res,200,{resources:await federationRegistry.list(actor)});
  const resourcePrefix='/v1/federation/resources/';if(method==='DELETE'&&federationRegistry&&path.startsWith(resourcePrefix)){const resourceId=path.slice(resourcePrefix.length);if(!resourceId||resourceId.includes('/'))return send(res,404,{error:{code:'resource_not_found',message:'Resource server not found.'}});return await federationRegistry.revoke(resourceId,actor)?send(res,200,{revoked:true}):send(res,404,{error:{code:'resource_not_found',message:'Resource server not found.'}})}
  if(method==='POST'&&path==='/v1/applications'){
   const b=await readBody(req);
   if(diiFirstPartyMetadataOnly){
    if(typeof b.organisationId!=='string'||!b.organisationId)return send(res,400,{error:{code:'organisation_required',message:'An organisationId is required.'}});
    const idempotencyKey=req.headers['idempotency-key'];
    if(typeof idempotencyKey!=='string'||!/^[A-Za-z0-9._~-]{16,128}$/.test(idempotencyKey))return send(res,400,{error:{code:'invalid_idempotency_key',message:'A valid Idempotency-Key header is required.'}});
    if(!await authorize(actor,b.organisationId,'applications:manage'))return denied(res);
    return send(res,201,await applicationRegistry.createMetadata({ownerIdentityId:actor,organisationId:b.organisationId,name:b.name,type:b.type,redirectUris:b.redirectUris,scopes:b.scopes??[],idempotencyKey}));
   }
   const created=await applicationRegistry.create({ownerIdentityId:actor,name:b.name,type:b.type,redirectUris:b.redirectUris,scopes:b.scopes??[]});return send(res,201,created)
  }
  if(method==='GET'&&path==='/v1/applications'){
   if(diiFirstPartyMetadataOnly){
    const organisationId=requestUrl.searchParams.get('organisationId');
    if(!organisationId)return send(res,400,{error:{code:'organisation_required',message:'An organisationId query parameter is required.'}});
    if(!await authorize(actor,organisationId,'applications:manage'))return denied(res);
    return send(res,200,{applications:await applicationRegistry.listForOrganisation(organisationId)});
   }
   return send(res,200,{applications:await applicationRegistry.list(actor)});
  }
  const scopePrefix='/v1/applications/',scopeSuffix='/scopes',scopeId=method==='PATCH'&&path.startsWith(scopePrefix)&&path.endsWith(scopeSuffix)?path.slice(scopePrefix.length,-scopeSuffix.length):'';
  if(scopeId&&!scopeId.includes('/')){
   const b=await readBody(req);if(!Array.isArray(b.scopes))return send(res,400,{error:{code:'invalid_scopes',message:'A scopes array is required.'}});
   if(diiFirstPartyMetadataOnly){const current=await applicationRegistry.find(scopeId);if(!current)return send(res,404,{error:{code:'application_not_found',message:'Application not found.'}});if(!await authorize(actor,current.organisationId,'applications:manage'))return denied(res);const updated=await applicationRegistry.update(scopeId,actor,{scopes:b.scopes});return updated?send(res,200,{application:updated}):send(res,404,{error:{code:'application_not_found',message:'Application not found.'}})}
   const updated=await applicationRegistry.updateScopes(scopeId,actor,b.scopes);return updated?send(res,200,{application:updated}):send(res,404,{error:{code:'application_not_found',message:'Application not found.'}})
  }
  let m=/^\/v1\/applications\/([^/]+)\/secret\/rotate$/.exec(path);
  if(m&&method==='POST'){
   if(diiFirstPartyMetadataOnly)return send(res,410,{error:{code:'credential_authority_moved',message:'Application credentials and rotation are owned by MAS.'}});
   const result=await applicationRegistry.rotate(m[1],actor);return result?send(res,200,result):send(res,404,{error:{code:'application_not_found',message:'Application not found.'}})
  }
  m=/^\/v1\/applications\/([^/]+)$/.exec(path);
  if(m&&method==='DELETE'){if(diiFirstPartyMetadataOnly){const current=await applicationRegistry.find(m[1]);if(!current)return send(res,404,{error:{code:'application_not_found',message:'Application not found.'}});if(!await authorize(actor,current.organisationId,'applications:manage'))return denied(res)}return await applicationRegistry.revoke(m[1],actor)?send(res,204,{}):send(res,404,{error:{code:'application_not_found',message:'Application not found.'}})}
  if(method==='POST'&&path==='/v1/organisations'){const b=await readBody(req);return send(res,201,{organisation:await organisationService.create({name:b.name,ownerIdentityId:actor})})}
  if(method==='GET'&&path==='/v1/organisations')return send(res,200,{organisations:await organisationService.list(actor)});
  m=/^\/v1\/organisations\/([^/]+)\/members$/.exec(path);
  if(m&&method==='GET'){if(!await authorize(actor,m[1],'members:manage'))return denied(res);return send(res,200,{members:await organisationService.members(m[1])})}
  if(m&&method==='POST'){if(!await authorize(actor,m[1],'members:manage'))return denied(res);const b=await readBody(req);const member=await organisationService.addMember(m[1],b.identityId,b.role);return member?send(res,201,{membership:member}):send(res,404,{error:{code:'organisation_not_found',message:'Organisation not found.'}})}
  m=/^\/v1\/organisations\/([^/]+)\/members\/([^/]+)$/.exec(path);
  if(m&&method==='PATCH'){if(!await authorize(actor,m[1],'members:manage'))return denied(res);const b=await readBody(req);const member=await organisationService.updateRole(m[1],m[2],b.role);return member?send(res,200,{membership:member}):send(res,404,{error:{code:'membership_not_found',message:'Membership not found.'}})}
  if(m&&method==='DELETE'){if(!await authorize(actor,m[1],'members:manage'))return denied(res);return await organisationService.removeMember(m[1],m[2])?send(res,204,{}):send(res,404,{error:{code:'membership_not_found',message:'Membership not found.'}})}
  m=/^\/v1\/organisations\/([^/]+)\/authorization-policy$/.exec(path);
  if(m&&method==='GET'){
   if(!await authorize(actor,m[1],'organisation:manage'))return denied(res);
   if(!authorizationPolicyRegistry)return send(res,501,{error:{code:'capability_not_configured',message:'Durable authorization policy is not configured.'}});
   return send(res,200,{policy:await authorizationPolicyRegistry.find(m[1])});
  }
  if(m&&method==='PUT'){
   if(!await authorize(actor,m[1],'organisation:manage'))return denied(res);
   if(!authorizationPolicyRegistry)return send(res,501,{error:{code:'capability_not_configured',message:'Durable authorization policy is not configured.'}});
   const b=await readBody(req);
   const idempotencyKey=req.headers['idempotency-key'];
   if(!Number.isSafeInteger(b.expectedVersion)||b.expectedVersion<0||!Array.isArray(b.rules))return send(res,400,{error:{code:'invalid_authorization_policy',message:'A non-negative expectedVersion and rules array are required.'}});
   if(typeof idempotencyKey!=='string'||!/^[A-Za-z0-9._~-]{16,128}$/.test(idempotencyKey))return send(res,400,{error:{code:'invalid_idempotency_key',message:'A valid Idempotency-Key header is required.'}});
   const result=await authorizationPolicyRegistry.replace({organisationId:m[1],ownerIdentityId:actor,expectedVersion:b.expectedVersion,rules:b.rules,idempotencyKey});
   return send(res,200,{policy:result});
  }
  m=/^\/v1\/organisations\/([^/]+)\/service-identities$/.exec(path);
  if(m&&method==='GET'){if(!await authorize(actor,m[1],'service-identities:manage'))return denied(res);return send(res,200,{serviceIdentities:diiFirstPartyMetadataOnly?await serviceIdentityRegistry.listForOrganisation(m[1]):await serviceIdentityRegistry.list(m[1])})}
  if(m&&method==='POST'){
   if(!await authorize(actor,m[1],'service-identities:manage'))return denied(res);
   const b=await readBody(req);
   if(diiFirstPartyMetadataOnly){
    if(b.scopes!==undefined)return send(res,400,{error:{code:'authorization_policy_managed',message:'Service permissions are managed by DII authorization policy; service metadata does not store credential scopes.'}});
    const idempotencyKey=req.headers['idempotency-key'];
    if(typeof idempotencyKey!=='string'||!/^[A-Za-z0-9._~-]{16,128}$/.test(idempotencyKey))return send(res,400,{error:{code:'invalid_idempotency_key',message:'A valid Idempotency-Key header is required.'}});
    return send(res,201,await serviceIdentityRegistry.create({ownerIdentityId:actor,organisationId:m[1],name:b.name,description:b.description??'',idempotencyKey}));
   }
   if(!Array.isArray(b.scopes)||b.scopes.some(s=>!ALL_PERMISSIONS.includes(s)))return send(res,400,{error:{code:'invalid_service_scopes',message:'Service scopes must be selected from the permission catalogue.'}});
   return send(res,201,await serviceIdentityRegistry.create({organisationId:m[1],name:b.name,scopes:b.scopes}));
  }
  m=/^\/v1\/organisations\/([^/]+)\/service-identities\/([^/]+)\/scopes$/.exec(path);
  if(m&&method==='PATCH'){
   if(!await authorize(actor,m[1],'service-identities:manage'))return denied(res);
   if(diiFirstPartyMetadataOnly)return send(res,410,{error:{code:'authorization_policy_managed',message:'Service permissions are managed by the DII authorization policy provider.'}});
   const b=await readBody(req);if(!Array.isArray(b.scopes)||b.scopes.some(scope=>!ALL_PERMISSIONS.includes(scope)))return send(res,400,{error:{code:'invalid_service_scopes',message:'Service scopes must be selected from the permission catalogue.'}});
   const updated=await serviceIdentityRegistry.updateScopes(m[2],m[1],b.scopes);return updated?send(res,200,{serviceIdentity:updated}):send(res,404,{error:{code:'service_identity_not_found',message:'Service identity not found.'}});
  }
  m=/^\/v1\/organisations\/([^/]+)\/service-identities\/([^/]+)\/secret\/rotate$/.exec(path);
  if(m&&method==='POST'){
   if(!await authorize(actor,m[1],'service-identities:manage'))return denied(res);
   if(diiFirstPartyMetadataOnly)return send(res,410,{error:{code:'credential_authority_moved',message:'Service credentials and rotation are owned by MAS.'}});
   const v=await serviceIdentityRegistry.rotate(m[2],m[1]);return v?send(res,200,v):send(res,404,{error:{code:'service_identity_not_found',message:'Service identity not found.'}});
  }
  m=/^\/v1\/organisations\/([^/]+)\/service-identities\/([^/]+)$/.exec(path);
  if(m&&method==='PATCH'){
   if(!await authorize(actor,m[1],'service-identities:manage'))return denied(res);
   const b=await readBody(req);
   if(!diiFirstPartyMetadataOnly)return send(res,404,{error:{code:'not_found',message:'The requested endpoint does not exist.'}});
   if(Object.keys(b).some(key=>!['name','description'].includes(key)))return send(res,400,{error:{code:'invalid_service_metadata',message:'Only name and description metadata can be updated.'}});
   const updated=await serviceIdentityRegistry.update(m[2],actor,b);return updated?send(res,200,{serviceIdentity:updated}):send(res,404,{error:{code:'service_identity_not_found',message:'Service identity not found.'}});
  }
  if(m&&method==='DELETE'){if(!await authorize(actor,m[1],'service-identities:manage'))return denied(res);return await serviceIdentityRegistry.revoke(m[2],diiFirstPartyMetadataOnly?actor:m[1])?send(res,204,{}):send(res,404,{error:{code:'service_identity_not_found',message:'Service identity not found.'}})}
  return send(res,404,{error:{code:'not_found',message:'The requested endpoint does not exist.'}});
 }catch(error){const code=error?.code??'request_failed';if(path.startsWith('/oauth2/')||path==='/.well-known/openid-configuration'){const status=error?.status??({INVALID_CLIENT:401,UNAUTHORIZED_CLIENT:400,INVALID_SCOPE:400,INVALID_AUDIENCE:400,INVALID_REDIRECT_URI:400,INVALID_STATE:400,INVALID_NONCE:400,INVALID_PKCE:400,INVALID_GRANT:400,INVALID_IDENTITY:401,INVALID_CONSENT:400,INVALID_TOKEN:401,INVALID_TOKEN_TYPE:400,INVALID_TARGET:400,INVALID_RESOURCE_NAME:400,INVALID_RESOURCE_AUDIENCE:400,INVALID_RESOURCE_OWNER:400,INVALID_RESOURCE_CLIENTS:400,INVALID_RESOURCE_SCOPES:400,RESOURCE_AUDIENCE_EXISTS:409,INVALID_TARGET:400,UNAUTHORIZED_CLIENT:400,INVALID_SUBJECT_TOKEN:401}[code]??500);return send(res,status,{error:status>=500?'server_error':code.toLowerCase(),error_description:status>=500?'The token request could not be completed.':(OAUTH_ERROR_DESCRIPTIONS[code]??'The token request could not be completed.')})}const status=error?.status??({IDENTITY_EXISTS:409,INVALID_EMAIL:400,INVALID_DISPLAY_NAME:400,INVALID_PASSWORD:400,INVALID_CREDENTIALS:401,PASSWORD_REUSE:409,INVALID_STATUS:400,INVALID_APPLICATION_NAME:400,INVALID_APPLICATION_TYPE:400,INVALID_REDIRECT_URIS:400,INVALID_APPLICATION_SCOPES:400,INVALID_ORGANISATION_NAME:400,INVALID_MEMBER_ROLE:400,INVALID_SERVICE_IDENTITY_NAME:400,INVALID_SERVICE_SCOPES:400,INVALID_ORGANISATION_ID:400,MEMBERSHIP_EXISTS:409,OWNER_ROLE_PROTECTED:409,IDENTITY_NOT_FOUND:404,INVALID_CUSTOMER_IDENTITY:502,INVALID_CUSTOMER_SESSION:502,CUSTOMER_IDENTITY_PROVIDER_UNAVAILABLE:503,ACCOUNT_SECURITY_UNAVAILABLE:503,MFA_METHOD_NOT_SUPPORTED:501,MFA_ALREADY_ENABLED:409,INVALID_MFA_RESPONSE:401,INVALID_RECOVERY_REQUEST:400,ACCOUNT_DELETION_OWNERSHIP_BLOCKED:409,ACCOUNT_DELETION_GRACE_EXPIRED:409,IDENTITY_NOT_ACTIVE:409,DII_SERVICE_AUTH_REQUIRED:401,DII_SERVICE_OPERATION_FORBIDDEN:403,INVALID_DII_REGISTRATION_REQUEST:400,DII_REGISTRATION_UNAVAILABLE:503,DII_REGISTRATION_INVALID_RESULT:502,INVALID_IDEMPOTENCY_KEY:400,INVALID_AUTHORIZATION_POLICY:400,AUTHORIZATION_POLICY_VERSION_CONFLICT:409}[code]??500);return send(res,status,{error:{code:status>=500?'internal_error':code.toLowerCase(),message:'The request could not be completed.'}})}
 };
 return createServer(handler);
}