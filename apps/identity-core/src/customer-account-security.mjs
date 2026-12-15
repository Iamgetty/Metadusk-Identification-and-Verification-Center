import { customerIdentityId } from './customer-identity-provider.mjs';
const fail=(message,code,status=400)=>Object.assign(new Error(message),{code,status});
const EMAIL=/^[^\s@]+@[^\s@]+\.[^\s@]+$/,TOKEN=/^[A-Za-z0-9._~-]{32,256}$/,ID=/^[A-Za-z0-9._~-]{1,128}$/,CODE=/^\d{6,8}$/;
const B64URL=/^[A-Za-z0-9_-]{1,16384}$/;
const SESSION_TOKEN=/^[A-Za-z0-9._~-]{40,128}$/;
const RECOVERY_CODE=/^[A-F0-9]{4}(?:-[A-F0-9]{4}){3}$/;
const ISO_TIME=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
function validTime(value){
 if(value===null||value===undefined)return true;
 if(typeof value!=='string'||value.length>64||!ISO_TIME.test(value))return false;
 const match=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/.exec(value);
 if(!match)return false;
 const [,yText,mText,dText,hText,minText,sText]=match;
 const y=Number(yText),m=Number(mText),d=Number(dText),h=Number(hText),min=Number(minText),sec=Number(sText);
 if(m<1||m>12||h>23||min>59||sec>59)return false;
 const leap=y%4===0&&(y%100!==0||y%400===0);
 const days=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31];
 return d>=1&&d<=days[m-1]&&Number.isFinite(Date.parse(value));
}
function safePublicOptions(value){if(!value||typeof value!=='object'||Array.isArray(value)||Object.getPrototypeOf(value)!==Object.prototype)return null;try{const encoded=JSON.stringify(value);if(typeof encoded!=='string'||Buffer.byteLength(encoded)>8192)return null;const parsed=JSON.parse(encoded);return parsed&&typeof parsed==='object'&&!Array.isArray(parsed)?parsed:null}catch{return null}}
function validWebAuthnCredential(value,operation){
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.getPrototypeOf(value)!==Object.prototype)return false;
 if(Object.keys(value).some(k=>!['id','rawId','type','response','clientExtensionResults','authenticatorAttachment'].includes(k)))return false;
 if(typeof value.id!=='string'||!B64URL.test(value.id)||typeof value.rawId!=='string'||!B64URL.test(value.rawId)||value.type!=='public-key')return false;
 if(Buffer.from(value.id,'base64url').toString('base64url')!==value.id||Buffer.from(value.rawId,'base64url').toString('base64url')!==value.rawId||value.id!==value.rawId)return false;
 const r=value.response;if(!r||typeof r!=='object'||Array.isArray(r)||Object.getPrototypeOf(r)!==Object.prototype)return false;
 if(Object.keys(r).some(k=>!['clientDataJSON','attestationObject','authenticatorData','signature','userHandle','transports'].includes(k)))return false;
 if(typeof r.clientDataJSON!=='string'||!B64URL.test(r.clientDataJSON))return false;
 const registration=typeof r.attestationObject==='string'&&B64URL.test(r.attestationObject);
 const assertion=typeof r.authenticatorData==='string'&&B64URL.test(r.authenticatorData)&&typeof r.signature==='string'&&B64URL.test(r.signature);
 if(operation==='enroll'&&!registration)return false;
 if(operation==='disable'&&!assertion)return false;
 if(r.userHandle!==undefined&&r.userHandle!==null&&(typeof r.userHandle!=='string'||!B64URL.test(r.userHandle)))return false;
 if(r.transports!==undefined&&(!Array.isArray(r.transports)||r.transports.length>8||r.transports.some(t=>!['ble','hybrid','internal','nfc','usb'].includes(t))))return false;
 if(value.clientExtensionResults!==undefined&&(!value.clientExtensionResults||typeof value.clientExtensionResults!=='object'||Array.isArray(value.clientExtensionResults)))return false;
 if(value.authenticatorAttachment!==undefined&&!['platform','cross-platform'].includes(value.authenticatorAttachment))return false;
 return true;
}
function validMfaProof(method,proof,operation){return method==='totp'?typeof proof==='string'&&CODE.test(proof):validWebAuthnCredential(proof,operation);}
const METHODS=['completeMfaLogin','requestPasswordReset','completePasswordReset','requestEmailVerification','completeEmailVerification','listSessions','revokeSession','revokeAllSessions','beginMfaEnrollment','confirmMfaEnrollment','beginMfaDisable','disableMfa'];
export function createCustomerAccountSecurityServices({provider,tenantId}){
 if(!provider||typeof provider!=='object'||typeof tenantId!=='string'||!tenantId)throw new TypeError('A customer provider and tenant are required.');
 const context=Object.freeze({tenantId});
 const call=async(name,...args)=>{if(typeof provider[name]!=='function')throw fail('This account-security capability is not configured by the customer identity provider.','CAPABILITY_NOT_CONFIGURED',501);try{return await provider[name](...args,context)}catch{throw fail('Customer identity provider is unavailable.','CUSTOMER_IDENTITY_PROVIDER_UNAVAILABLE',503)}};
 const subjectFor=id=>{if(typeof id!=='string'||!id.startsWith('mdi_ext_'))throw fail('A valid customer identity is required.','INVALID_CUSTOMER_IDENTITY',400);const p=id.slice(8).split('.');if(p.length!==2)throw fail('A valid customer identity is required.','INVALID_CUSTOMER_IDENTITY',400);try{const t=Buffer.from(p[0],'base64url').toString(),s=Buffer.from(p[1],'base64url').toString();if(t!==tenantId||!s||/[\u0000-\u001f\u007f]/.test(s)||Buffer.from(t).toString('base64url')!==p[0]||Buffer.from(s).toString('base64url')!==p[1])throw Error();return s}catch{throw fail('A valid customer identity is required.','INVALID_CUSTOMER_IDENTITY',400)}};
 return Object.freeze({
  async verifyCurrentMfa(identityId,proof,method='totp') {
   const subject=subjectFor(identityId);
   if(!['totp','webauthn'].includes(method)||
      !validMfaProof(method,proof,'disable')) {
    throw fail('A valid current MFA proof is required.','INVALID_MFA_RESPONSE',400);
   }
   const result=await call('verifyCurrentMfa',subject,{method,proof});
   if(!result||typeof result.required!=='boolean'||typeof result.verified!=='boolean'||
      (!result.required&&result.verified!==true)) {
    throw fail('Customer provider returned an invalid MFA verification result.','INVALID_MFA_RESPONSE',502);
   }
   return {required:result.required,verified:result.verified};
  },
  async completeMfaLogin(challengeToken,proof,method='totp',requestContext={}) {
   if(typeof challengeToken!=='string'||!TOKEN.test(challengeToken)||
      !['totp','webauthn','recovery_code'].includes(method)||!(method==='recovery_code'?typeof proof==='string'&&RECOVERY_CODE.test(proof):validMfaProof(method,proof,'disable'))) {
    throw fail('A valid MFA challenge and proof are required.','INVALID_MFA_RESPONSE',400);
   }
   const result=await call('completeMfaLogin',{
    challengeToken,method,proof,
    requestContext:requestContext&&typeof requestContext==='object'?{
     ipAddress:typeof requestContext.ipAddress==='string'?requestContext.ipAddress:null,
     userAgent:typeof requestContext.userAgent==='string'?requestContext.userAgent.slice(0,512):null,
    }:{},
   });
   if(!result)return null;
   if(typeof result.subject!=='string'||result.subject.length<1||result.subject.length>256||
      typeof result.sessionToken!=='string'||!SESSION_TOKEN.test(result.sessionToken)||
      !validTime(result.expiresAt)||Date.parse(result.expiresAt)<=Date.now()||
      !validTime(result.authTime)||Date.parse(result.authTime)>Date.now()) {
    if(typeof result.sessionToken==='string'&&SESSION_TOKEN.test(result.sessionToken)&&typeof provider.revokeSession==='function'){
     try { await provider.revokeSession(result.sessionToken,context); } catch {}
    }
    throw fail('Customer provider returned an invalid MFA session.','INVALID_CUSTOMER_SESSION',502);
   }
   let identityId;
   try { identityId=customerIdentityId(tenantId,result.subject); }
   catch {
    if(typeof provider.revokeSession==='function'){try { await provider.revokeSession(result.sessionToken,context); } catch {}}
    throw fail('Customer provider returned an invalid MFA identity.','INVALID_CUSTOMER_IDENTITY',502);
   }
   const identity=await call('getIdentity',result.subject);
   if(!identity||identity.subject!==result.subject||identity.status!=='active'){
    if(typeof provider.revokeSession==='function'){try { await provider.revokeSession(result.sessionToken,context); } catch {}}
    return null;
   }
   return {identity:{id:identityId},token:result.sessionToken,expiresAt:result.expiresAt,authTime:result.authTime};
  },
  async requestPasswordReset(email){if(typeof email!=='string'||email.length>254||!EMAIL.test(email))throw fail('A valid email address is required.','INVALID_EMAIL',400);await call('requestPasswordReset',{email});return{accepted:true}},
  async completePasswordReset(token,newPassword){if(typeof token!=='string'||!TOKEN.test(token)||typeof newPassword!=='string'||newPassword.length<12||newPassword.length>1024)throw fail('A valid reset token and password of at least 12 characters are required.','INVALID_RECOVERY_REQUEST',400);return{completed:(await call('completePasswordReset',{token,newPassword}))===true}},
  async requestEmailVerification(identityId){await call('requestEmailVerification',subjectFor(identityId));return{accepted:true}},
  async completeEmailVerification(token){if(typeof token!=='string'||!TOKEN.test(token))throw fail('A valid verification token is required.','INVALID_VERIFICATION_TOKEN',400);return{verified:(await call('completeEmailVerification',{token}))===true}},
  async listSessions(identityId){const items=await call('listSessions',subjectFor(identityId));if(!Array.isArray(items)||items.length>100)throw fail('Customer provider returned invalid session metadata.','INVALID_SESSION_METADATA',502);return items.map(x=>{if(!x||typeof x!=='object'||Array.isArray(x)||typeof x.id!=='string'||!ID.test(x.id)||!validTime(x.createdAt)||!validTime(x.lastSeenAt)||!validTime(x.expiresAt)||(x.current!==undefined&&typeof x.current!=='boolean'))throw fail('Customer provider returned invalid session metadata.','INVALID_SESSION_METADATA',502);return{id:x.id,createdAt:x.createdAt??null,lastSeenAt:x.lastSeenAt??null,expiresAt:x.expiresAt??null,current:x.current===true}})},
  async revokeAllSessions(identityId){const result=await call('revokeAllSessions',subjectFor(identityId));const count=typeof result==='number'?result:result?.revoked;if(!Number.isSafeInteger(count)||count<0)throw fail('Customer provider returned invalid session revocation metadata.','INVALID_SESSION_METADATA',502);return{revoked:count}},
  async revokeSession(identityId,sessionId){if(typeof sessionId!=='string'||!ID.test(sessionId))throw fail('A valid session identifier is required.','INVALID_SESSION_ID',400);return{revoked:(await call('revokeSession',subjectFor(identityId),sessionId))===true}},
  async beginMfaEnrollment(identityId,method){if(!['totp','webauthn'].includes(method))throw fail('Supported MFA methods are totp and webauthn.','INVALID_MFA_METHOD',400);const r=await call('beginMfaEnrollment',subjectFor(identityId),method);if(!r||typeof r.challengeId!=='string'||!ID.test(r.challengeId))throw fail('Customer provider returned invalid MFA enrollment metadata.','INVALID_MFA_RESPONSE',502);if(method==='totp'&&(typeof r.provisioningUri!=='string'||r.provisioningUri.length>2048||!/^otpauth:\/\/totp\//.test(r.provisioningUri)))throw fail('Customer provider returned invalid MFA enrollment metadata.','INVALID_MFA_RESPONSE',502);const publicOptions=method==='webauthn'?safePublicOptions(r.publicOptions):null;if(method==='webauthn'&&!publicOptions)throw fail('Customer provider returned invalid MFA enrollment metadata.','INVALID_MFA_RESPONSE',502);return{challengeId:r.challengeId,method,...(method==='totp'?{provisioningUri:r.provisioningUri}:{}),...(method==='webauthn'?{publicOptions}:{})}},
  async confirmMfaEnrollment(identityId,challengeId,proof){if(typeof challengeId!=='string'||!ID.test(challengeId)||(!validMfaProof('totp',proof,'enroll')&&!validMfaProof('webauthn',proof,'enroll')))throw fail('A valid MFA challenge and response are required.','INVALID_MFA_RESPONSE',400);const result=await call('confirmMfaEnrollment',subjectFor(identityId),challengeId,proof);if(result===true)return{enabled:true};if(!result||result.enabled!==true)return{enabled:false};if(result.recoveryCodes===undefined)return{enabled:true};if(!Array.isArray(result.recoveryCodes)||result.recoveryCodes.length<8||result.recoveryCodes.length>16||result.recoveryCodes.some(code=>typeof code!=='string'||!RECOVERY_CODE.test(code))||new Set(result.recoveryCodes).size!==result.recoveryCodes.length)throw fail('Customer provider returned invalid recovery codes.','INVALID_MFA_RESPONSE',502);return{enabled:true,recoveryCodes:[...result.recoveryCodes]}},
  async beginMfaDisable(identityId,method){if(method!=='webauthn')throw fail('A disable challenge is only required for WebAuthn.','INVALID_MFA_METHOD',400);const r=await call('beginMfaDisable',subjectFor(identityId),method);if(!r||typeof r.challengeId!=='string'||!ID.test(r.challengeId)||!safePublicOptions(r.publicOptions))throw fail('Customer provider returned invalid MFA disable challenge metadata.','INVALID_MFA_RESPONSE',502);return{challengeId:r.challengeId,method,publicOptions:safePublicOptions(r.publicOptions)}},
  async disableMfa(identityId,method,proof,challengeId){if(!['totp','webauthn'].includes(method)||!validMfaProof(method,proof,'disable')||(method==='webauthn'&&(typeof challengeId!=='string'||!ID.test(challengeId))))throw fail('A valid MFA method and confirmation are required.','INVALID_MFA_RESPONSE',400);const providerProof=method==='webauthn'?{challengeId,response:proof}:proof;return{disabled:(await call('disableMfa',subjectFor(identityId),method,providerProof))===true}},
  capabilities:Object.freeze({...Object.fromEntries(METHODS.map(n=>[n,typeof provider[n]==='function'])),recoveryCodes:provider.capabilities?.recoveryCodes===true||provider.capabilities?.mfaRecovery===true})
 });
}
