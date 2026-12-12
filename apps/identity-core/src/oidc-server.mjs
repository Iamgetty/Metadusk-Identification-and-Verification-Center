import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const fail=(message,code)=>Object.assign(new Error(message),{code});
const digest=value=>createHash('sha256').update(value).digest('hex');
const scopePattern=/^[a-z][a-z0-9:_-]{0,79}$/;
const oidcScopes=new Set(['openid','profile','email','offline_access']);
const verifierPattern=/^[A-Za-z0-9_-]{43,128}$/;
const challengePattern=/^[A-Za-z0-9_-]{43}$/;
const isoTimestampPattern=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export class OpenIdConnectServer {
  #codes=new Map();
  #pending=new Map();
  #consents=new Map();
  #revoked=new Map();
  #issued=new Map();
  #refreshTokens=new Map();

  constructor({applicationRegistry,identityService,signingKeys,issuer,stateStore,now=()=>Math.floor(Date.now()/1000),codeTtlSeconds=120,accessTokenTtlSeconds=600,refreshTokenTtlSeconds=2592000}) {
    if(!applicationRegistry||!identityService||!signingKeys)throw new TypeError('OpenID Connect dependencies are required');
    const url=new URL(issuer);
    if(!['https:','http:'].includes(url.protocol)||url.username||url.password||url.search||url.hash)throw new TypeError('Invalid OIDC issuer');
    if(!Number.isInteger(codeTtlSeconds)||codeTtlSeconds<30||codeTtlSeconds>300||!Number.isInteger(accessTokenTtlSeconds)||accessTokenTtlSeconds<60||accessTokenTtlSeconds>3600||!Number.isInteger(refreshTokenTtlSeconds)||refreshTokenTtlSeconds<3600||refreshTokenTtlSeconds>31536000)throw new TypeError('Invalid OIDC token lifetime');
    this.apps=applicationRegistry;this.identities=identityService;this.keys=signingKeys;this.issuer=url.href.replace(/\/$/,'');this.now=now;this.codeTtl=codeTtlSeconds;this.accessTtl=accessTokenTtlSeconds;this.refreshTtl=refreshTokenTtlSeconds;this.stateStore=stateStore;this.#refreshTokens=new Map();
  }

  async beginAuthorization({identityId,authTime,clientId,redirectUri,scope='openid',state,nonce,codeChallenge,codeChallengeMethod='S256'}) {
    this.#prune();
    const app=await this.apps.find(clientId);
    if(!app||app.status!=='active')throw fail('Unknown or inactive client.','INVALID_CLIENT');
    if(!app.redirectUris.includes(redirectUri))throw fail('Redirect URI does not exactly match a registered URI.','INVALID_REDIRECT_URI');
    if(typeof state!=='string'||state.length<16||state.length>512||/[\u0000-\u001f]/.test(state))throw fail('A valid state parameter is required.','INVALID_STATE');
    if(typeof nonce!=='string'||nonce.length<16||nonce.length>512||/[\u0000-\u001f]/.test(nonce))throw fail('A valid OIDC nonce is required.','INVALID_NONCE');
    if(codeChallengeMethod!=='S256'||typeof codeChallenge!=='string'||!challengePattern.test(codeChallenge))throw fail('PKCE S256 is required.','INVALID_PKCE');
    const scopes=typeof scope==='string'?scope.trim().split(/\s+/):[];
    if(!scopes.includes('openid')||new Set(scopes).size!==scopes.length||scopes.some(s=>!scopePattern.test(s)||(!oidcScopes.has(s)&&!app.scopes.includes(s))))throw fail('Requested OpenID scopes are invalid or not granted to this client.','INVALID_SCOPE');
    const identity=await this.identities.getById(identityId);
    if(!identity||identity.status!=='active')throw fail('An active identity is required.','INVALID_IDENTITY');
    const consentKey=identityId+':'+clientId;
    const priorConsent=this.#consents.get(consentKey),priorScopes=this.stateStore?await this.stateStore.getConsent(identityId,clientId):(priorConsent&&(priorConsent.clientVersion??1)===(app.tokenVersion??1)?[...priorConsent.scopes]:[]);
    const prior=new Set(priorScopes);
    const authTimeMs=typeof authTime==='string'&&isoTimestampPattern.test(authTime)?Date.parse(authTime):NaN;
    const clockValue=this.now();const serverNowSeconds=clockValue>1e12?Math.floor(clockValue/1000):clockValue;if(!Number.isFinite(authTimeMs)||!Number.isFinite(serverNowSeconds)||Math.floor(authTimeMs/1000)>serverNowSeconds)throw fail('A valid original authentication time is required.','INVALID_AUTH_TIME');
    const request={identityId,clientId,clientVersion:app.tokenVersion??1,redirectUri,scopes,state,nonce,codeChallenge,createdAt:this.now(),authTime:Math.floor(authTimeMs/1000)};
    if(scopes.every(s=>prior.has(s)))return this.#issueCode(request);
    const id=randomBytes(24).toString('base64url'),key=Buffer.from(digest(id),'hex');
    if(this.stateStore)await this.stateStore.createPending(key,request,request.createdAt+300);
    else this.#pending.set(digest(id),request);
    return{consent_required:true,consent_request_id:id,client:{client_id:app.clientId,name:app.name},scopes:[...scopes],redirect_uri:redirectUri};
  }

  async completeConsent({identityId,consentRequestId,decision}) {
    this.#prune();
    if(typeof consentRequestId!=='string'||!['approve','deny'].includes(decision))throw fail('A valid consent request and decision are required.','INVALID_CONSENT');
    const key=digest(consentRequestId);
    let request;
    if(this.stateStore)request=await this.stateStore.consumePending(Buffer.from(key,'hex'),identityId);
    else {request=this.#pending.get(key);if(request?.identityId===identityId)this.#pending.delete(key);}
    if(!request||request.createdAt+300<this.now())throw fail('Consent request is invalid or expired.','INVALID_CONSENT');
    if(request.identityId!==identityId)throw fail('Consent request is not assigned to this identity.','INVALID_CONSENT');
    if(decision==='deny')return{approved:false,redirect_url:this.#redirect(request.redirectUri,{error:'access_denied',state:request.state})};
    const identity=await this.identities.getById(identityId),app=await this.apps.find(request.clientId);
    if(!identity||identity.status!=='active'||!app||app.status!=='active'||(request.clientVersion??1)!==(app.tokenVersion??1))throw fail('Identity, client or requested permissions changed before consent completed.','INVALID_CONSENT');
    const consentKey=identityId+':'+request.clientId;
    if(this.stateStore)await this.stateStore.saveConsent(identityId,request.clientId,request.scopes);
    else {const existing=this.#consents.get(consentKey),sameVersion=existing&&(existing.clientVersion??1)===(app.tokenVersion??1),granted=sameVersion?new Set(existing.scopes):new Set();for(const scope of request.scopes)granted.add(scope);this.#consents.set(consentKey,{clientVersion:app.tokenVersion??1,scopes:granted,grantedAt:sameVersion?existing.grantedAt:new Date().toISOString()});}
    return{approved:true,...await this.#issueCode(request)};
  }

  async #issueCode(request) {
    this.#prune();
    const code=randomBytes(32).toString('base64url'),record={...request,expiresAt:this.now()+this.codeTtl};
    if(this.stateStore)await this.stateStore.createAuthorizationCode(Buffer.from(digest(code),'hex'),record);
    else this.#codes.set(digest(code),record);
    return{consent_required:false,redirect_url:this.#redirect(request.redirectUri,{code,state:request.state}),expires_in:this.codeTtl};
  }

  #redirect(uri,params) {const url=new URL(uri);for(const[key,value]of Object.entries(params))url.searchParams.set(key,value);return url.href;}

  async exchangeCode({code,clientId,clientSecret,redirectUri,codeVerifier}) {
    this.#prune();
    if(typeof code!=='string'||code.length<32||code.length>128)throw fail('Authorization code is invalid.','INVALID_GRANT');
    const app=await this.apps.find(clientId);
    if(!app||app.status!=='active')throw fail('Client is invalid.','INVALID_CLIENT');
    if(app.type==='confidential'&&!await this.apps.authenticate(clientId,clientSecret))throw fail('Client authentication failed.','INVALID_CLIENT');
    if(app.type==='public'&&clientSecret)throw fail('Public clients must not authenticate with a secret.','INVALID_CLIENT');
    const key=digest(code);
    let record;
    if(this.stateStore){
      if(typeof this.stateStore.getAuthorizationCodeChallenge!=='function')throw new TypeError('OIDC state store must support non-consuming PKCE challenge lookup.');
      const expectedChallenge=await this.stateStore.getAuthorizationCodeChallenge(Buffer.from(key,'hex'),clientId,redirectUri);
      if(typeof expectedChallenge!=='string')throw fail('Authorization code is invalid, expired or already used.','INVALID_GRANT');
      if(typeof codeVerifier!=='string'||!verifierPattern.test(codeVerifier))throw fail('PKCE verifier is invalid.','INVALID_GRANT');
      const challenge=createHash('sha256').update(codeVerifier).digest('base64url'),actual=Buffer.from(challenge),expected=Buffer.from(expectedChallenge);
      if(actual.length!==expected.length||!timingSafeEqual(actual,expected))throw fail('PKCE verification failed.','INVALID_GRANT');
      record=await this.stateStore.redeemAuthorizationCode(Buffer.from(key,'hex'),clientId,redirectUri,expectedChallenge);
    }else{
      record=this.#codes.get(key);
      if(!record||record.expiresAt<=this.now()||record.clientId!==clientId||record.redirectUri!==redirectUri)throw fail('Authorization code is invalid, expired or already used.','INVALID_GRANT');
    if((record.clientVersion??1)!==(app.tokenVersion??1))throw fail('Authorization code was invalidated by a client permission change.','INVALID_GRANT');
      if(typeof codeVerifier!=='string'||!verifierPattern.test(codeVerifier))throw fail('PKCE verifier is invalid.','INVALID_GRANT');
      const challenge=createHash('sha256').update(codeVerifier).digest('base64url'),actual=Buffer.from(challenge),expected=Buffer.from(record.codeChallenge);
      if(actual.length!==expected.length||!timingSafeEqual(actual,expected))throw fail('PKCE verification failed.','INVALID_GRANT');
      this.#codes.delete(key);
    }
    if(!record||record.expiresAt<=this.now()||record.clientId!==clientId||record.redirectUri!==redirectUri)throw fail('Authorization code is invalid, expired or already used.','INVALID_GRANT');
    if((record.clientVersion??1)!==(app.tokenVersion??1))throw fail('Authorization code was invalidated by a client permission or credential change.','INVALID_GRANT');
    const identity=await this.identities.getById(record.identityId);
    if(!identity||identity.status!=='active')throw fail('Identity is unavailable.','INVALID_IDENTITY');
    const now=this.now(),jti=randomBytes(24).toString('base64url'),access={iss:this.issuer,sub:record.identityId,aud:clientId,iat:now,exp:now+this.accessTtl,jti,client_id:clientId,client_version:app.tokenVersion??1,scope:record.scopes.join(' '),token_use:'oidc_access'};
    const accessToken=await this.keys.signClaims(access);
    const offlineAccess=record.scopes.includes('offline_access');
    let refreshToken;
    let familyId=null;
    if(offlineAccess) {
      refreshToken=randomBytes(32).toString('base64url');
      familyId=randomBytes(24).toString('base64url');
      const refreshExpiresAt=now+this.refreshTtl;
      if(this.stateStore)await this.stateStore.createRefreshToken({tokenHash:Buffer.from(digest(refreshToken),'hex'),familyId,identityId:record.identityId,clientId,scopes:record.scopes,authTime:record.authTime,expiresAt:refreshExpiresAt,jti,accessExpiresAt:access.exp,clientVersion:app.tokenVersion??1});
      else this.#refreshTokens.set(digest(refreshToken),{familyId,identityId:record.identityId,clientId,scopes:[...record.scopes],authTime:record.authTime,clientVersion:app.tokenVersion??1,expiresAt:refreshExpiresAt,consumed:false,revoked:false});
    }
    if(this.stateStore&&!offlineAccess)await this.stateStore.recordIssuedToken(jti,record.identityId,clientId,access.exp,null,record.scopes);
    else if(!this.stateStore)this.#issued.set(jti,{identityId:record.identityId,clientId,exp:access.exp,familyId});
    const idToken=await this.keys.signClaims({iss:this.issuer,sub:record.identityId,aud:clientId,iat:now,exp:now+this.accessTtl,nonce:record.nonce,auth_time:record.authTime,client_version:app.tokenVersion??1});
    return{access_token:accessToken,token_type:'Bearer',expires_in:this.accessTtl,scope:access.scope,id_token:idToken,...(refreshToken?{refresh_token:refreshToken}: {})};
  }

  async exchangeRefreshToken({refreshToken,clientId,clientSecret,scope}) {
    if(typeof refreshToken!=='string'||refreshToken.length<32||refreshToken.length>128)throw fail('Refresh token is invalid.','INVALID_GRANT');
    const app=await this.apps.find(clientId);
    if(!app||app.status!=='active')throw fail('Client is invalid.','INVALID_CLIENT');
    if(app.type==='confidential'&&!await this.apps.authenticate(clientId,clientSecret))throw fail('Client authentication failed.','INVALID_CLIENT');
    if(app.type==='public'&&clientSecret)throw fail('Public clients must not authenticate with a secret.','INVALID_CLIENT');
    const requested=typeof scope==='string'&&scope.trim()?scope.trim().split(/\s+/):null;
    if(requested&&(!requested.length||new Set(requested).size!==requested.length||requested.some(value=>!scopePattern.test(value))))throw fail('Requested refresh scopes are invalid.','INVALID_SCOPE');
    const replacement=randomBytes(32).toString('base64url'),now=this.now();
    let rotated;
    if(this.stateStore) {
      rotated=await this.stateStore.rotateRefreshToken({tokenHash:Buffer.from(digest(refreshToken),'hex'),newTokenHash:Buffer.from(digest(replacement),'hex'),expiresAt:now+this.refreshTtl,now,expectedClientId:clientId,expectedClientVersion:app.tokenVersion??1,requestedScopes:requested});
    } else {
      const key=digest(refreshToken),prior=this.#refreshTokens.get(key);
      if(!prior)rotated={status:'invalid'};
      else if(prior.clientId!==clientId)rotated={status:'invalid'};
      else if((prior.clientVersion??1)!==(app.tokenVersion??1)) {for(const value of this.#refreshTokens.values())if(value.familyId===prior.familyId)value.revoked=true;rotated={status:'invalid'};}
      else if(prior.consumed||prior.revoked||prior.processing) {
        for(const value of this.#refreshTokens.values())if(value.familyId===prior.familyId)value.revoked=true;
        for(const[jti,value]of this.#issued)if(value.familyId===prior.familyId&&value.exp>now)this.#revoked.set(jti,value.exp);
        rotated={status:'replay'};
      } else if(requested&&requested.some(value=>!prior.scopes.includes(value)))rotated={status:'invalid_scope'};
      else if(prior.expiresAt<=now)rotated={status:'expired'};
      else {
        prior.processing=true;
        const identity=await this.identities.getById(prior.identityId);
        if(prior.revoked) {
          rotated={status:'replay'};
        } else if(!identity||identity.status!=='active') {
          for(const value of this.#refreshTokens.values())if(value.familyId===prior.familyId)value.revoked=true;
          for(const[jti,value]of this.#issued)if(value.familyId===prior.familyId&&value.exp>now)this.#revoked.set(jti,value.exp);
          rotated={status:'identity_inactive'};
        } else {
          const consent=this.#consents.get(prior.identityId+':'+prior.clientId);
          if(!consent||(consent.clientVersion??1)!==(app.tokenVersion??1)||prior.scopes.some(value=>!consent.scopes.has(value))) {
            for(const value of this.#refreshTokens.values())if(value.familyId===prior.familyId)value.revoked=true;
            rotated={status:'consent_revoked'};
          } else {
            prior.processing=false;
            prior.consumed=true;
            rotated={status:'rotated',familyId:prior.familyId,identityId:prior.identityId,clientId:prior.clientId,scopes:[...prior.scopes],authTime:prior.authTime,clientVersion:prior.clientVersion??1};
            this.#refreshTokens.set(digest(replacement),{...rotated,expiresAt:prior.expiresAt,consumed:false,revoked:false});
          }
        }
      }
    }
    if(this.stateStore&&rotated.status==='rotated'&&(rotated.clientVersion??1)!==(app.tokenVersion??1)) {
      await this.stateStore.revokeRefreshToken(Buffer.from(digest(refreshToken),'hex'),clientId);
      throw fail('Refresh token was invalidated by a client permission or credential change.','INVALID_GRANT');
    }
    if(rotated.status==='replay')throw fail('Refresh-token reuse was detected; the token family has been revoked.','INVALID_GRANT');
    if(rotated.status==='invalid_scope')throw fail('Refresh-token scopes cannot be expanded.','INVALID_SCOPE');
    if(rotated.status!=='rotated'||rotated.clientId!==clientId)throw fail('Refresh token is invalid, expired, revoked or not issued to this client.','INVALID_GRANT');
    const scopes=requested??rotated.scopes;
    if(rotated.scopes.some(value=>!oidcScopes.has(value)&&!app.scopes.includes(value))){for(const value of this.#refreshTokens.values())if(value.familyId===rotated.familyId)value.revoked=true;for(const[jti,value]of this.#issued)if(value.familyId===rotated.familyId&&value.exp>now)this.#revoked.set(jti,value.exp);throw fail('A previously granted scope is no longer enabled for this client.','INVALID_SCOPE');}
    const identity=await this.identities.getById(rotated.identityId);
    if(!identity||identity.status!=='active')throw fail('Identity is unavailable.','INVALID_IDENTITY');
    const jti=randomBytes(24).toString('base64url'),access={iss:this.issuer,sub:rotated.identityId,aud:clientId,iat:now,exp:now+this.accessTtl,jti,client_id:clientId,client_version:app.tokenVersion??1,scope:scopes.join(' '),token_use:'oidc_access'};
    const accessToken=await this.keys.signClaims(access);
    if(this.stateStore)await this.stateStore.recordIssuedToken(jti,rotated.identityId,clientId,access.exp,rotated.familyId,scopes);
    else this.#issued.set(jti,{identityId:rotated.identityId,clientId,exp:access.exp,familyId:rotated.familyId});
    return{access_token:accessToken,token_type:'Bearer',expires_in:this.accessTtl,scope:access.scope,refresh_token:replacement};
  }

  async userInfo(token) {
    const claims=await this.#validateAccess(token);
    if(!claims||!claims.scope.split(' ').includes('openid'))throw fail('A valid OpenID access token is required.','INVALID_TOKEN');
    const app=await this.apps.find(claims.client_id);
    if(!app||app.status!=='active')throw fail('Client is unavailable.','INVALID_TOKEN');
    const identity=await this.identities.getById(claims.sub);
    if(!identity||identity.status!=='active')throw fail('Identity is unavailable.','INVALID_TOKEN');
    const scopes=new Set(claims.scope.split(' ')),result={sub:identity.id};
    if(scopes.has('profile'))result.name=identity.displayName;
    if(scopes.has('email')){result.email=identity.email;result.email_verified=Boolean(identity.emailVerified);}
    return result;
  }

  #prune() {
    const now=this.now();
    for(const[key,value]of this.#codes)if(value.expiresAt<=now)this.#codes.delete(key);
    for(const[key,value]of this.#pending)if(value.createdAt+300<=now)this.#pending.delete(key);
    for(const[key,value]of this.#revoked)if(value<=now)this.#revoked.delete(key);
    for(const[key,value]of this.#issued)if(value.exp<=now)this.#issued.delete(key);
    for(const[key,value]of this.#refreshTokens)if(value.expiresAt<=now||value.revoked)this.#refreshTokens.delete(key);
  }

  async #validateAccess(token) {
    this.#prune();
    if(typeof token!=='string'||token.length>16384)return null;
    const claims=this.keys.verifyToken(token),now=this.now();
    if(!claims||claims.iss!==this.issuer||claims.token_use!=='oidc_access'||typeof claims.sub!=='string'||typeof claims.client_id!=='string'||claims.aud!==claims.client_id||!Number.isInteger(claims.iat)||!Number.isInteger(claims.exp)||claims.exp<=now||claims.iat>now+30||typeof claims.jti!=='string'||typeof claims.scope!=='string')return null;
    if(!Number.isSafeInteger(claims.client_version)||claims.client_version<1)return null;
    const app=await this.apps.find(claims.client_id);
    if(!app||app.status!=='active'||(app.tokenVersion??1)!==claims.client_version)return null;
    if(this.stateStore?await this.stateStore.isTokenRevoked(claims.jti):this.#revoked.has(claims.jti))return null;
    return claims;
  }

  async validateAccessToken(token) {
    const claims=await this.#validateAccess(token);
    if(!claims)return null;
    const [app,identity]=await Promise.all([this.apps.find(claims.client_id),this.identities.getById(claims.sub)]);
    if(!app||app.status!=='active'||!identity||identity.status!=='active')return null;
    return claims;
  }

  async revoke(token,clientId) {
    const claims=await this.#validateAccess(token);
    if(claims&&claims.client_id===clientId) {
      if(this.stateStore)await this.stateStore.revokeToken(claims.jti,clientId,'oidc_access',claims.exp);
      else this.#revoked.set(claims.jti,claims.exp);
      return true;
    }
    if(typeof token!=='string'||token.length<32||token.length>128)return false;
    if(this.stateStore)return this.stateStore.revokeRefreshToken(Buffer.from(digest(token),'hex'),clientId);
    const record=this.#refreshTokens.get(digest(token));
    if(!record||record.clientId!==clientId)return false;
    for(const value of this.#refreshTokens.values())if(value.familyId===record.familyId)value.revoked=true;
    for(const[jti,value]of this.#issued)if(value.familyId===record.familyId&&value.exp>this.now())this.#revoked.set(jti,value.exp);
    return true;
  }

  async listConsents(identityId) {
    const identity=await this.identities.getById(identityId);
    if(!identity||identity.status!=='active')throw fail('An active identity is required.','INVALID_IDENTITY');
    if(this.stateStore)return this.stateStore.listConsents(identityId);
    const output=[];
    for(const[key,consent]of this.#consents) {
      if(!key.startsWith(identityId+':'))continue;
      const clientId=key.slice(identityId.length+1),app=await this.apps.find(clientId);
      if(!app||app.status!=='active'||(consent.clientVersion??1)!==(app.tokenVersion??1))continue;
      output.push({clientId,clientName:app.name,scopes:[...consent.scopes],grantedAt:consent.grantedAt??null});
    }
    return output;
  }

  async revokeConsent(identityId,clientId) {
    if(this.stateStore)return this.stateStore.revokeConsent(identityId,clientId);
    const removed=this.#consents.delete(identityId+':'+clientId);
    for(const[key,value]of this.#pending)if(value.identityId===identityId&&value.clientId===clientId)this.#pending.delete(key);
    for(const[key,value]of this.#codes)if(value.identityId===identityId&&value.clientId===clientId)this.#codes.delete(key);
    for(const[jti,value]of this.#issued)if(value.identityId===identityId&&value.clientId===clientId&&value.exp>this.now())this.#revoked.set(jti,value.exp);
    for(const value of this.#refreshTokens.values())if(value.identityId===identityId&&value.clientId===clientId)value.revoked=true;
    return removed;
  }

  async revokeIdentity(identityId) {
    if (this.stateStore) throw new Error('Durable identity lifecycle revocation must be handled by the customer state provider.');
    for (const [key, value] of this.#pending) if (value.identityId === identityId) this.#pending.delete(key);
    for (const [key, value] of this.#codes) if (value.identityId === identityId) this.#codes.delete(key);
    for (const key of this.#consents.keys()) if (key.startsWith(identityId + ':')) this.#consents.delete(key);
    for (const [jti, value] of this.#issued) if (value.identityId === identityId && value.exp > this.now()) this.#revoked.set(jti, value.exp);
    for (const value of this.#refreshTokens.values()) if (value.identityId === identityId) value.revoked = true;
  }

  metadata() {
    return{issuer:this.issuer,authorization_endpoint:this.issuer+'/oauth2/authorize',token_endpoint:this.issuer+'/oauth2/token',userinfo_endpoint:this.issuer+'/oauth2/userinfo',jwks_uri:this.issuer+'/oauth2/jwks',revocation_endpoint:this.issuer+'/oauth2/revoke',response_types_supported:['code'],response_modes_supported:['query'],grant_types_supported:['authorization_code','refresh_token'],subject_types_supported:['public'],id_token_signing_alg_values_supported:['EdDSA'],scopes_supported:['openid','profile','email','offline_access'],token_endpoint_auth_methods_supported:['client_secret_basic','none'],code_challenge_methods_supported:['S256'],claims_supported:['sub','iss','aud','exp','iat','nonce','auth_time','name','email','email_verified']};
  }
}
