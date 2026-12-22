import { createHash, createPublicKey, randomBytes } from 'node:crypto';
import { checkServerIdentity } from 'node:tls';
import { constants as fsConstants, closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { createIdentityId } from './identity-id.mjs';
import { PostgresAccountDeletionService } from './account-deletion-service.mjs';
import { PostgresMasSubjectReferenceRegistry } from './postgres-mas-subject-reference-registry.mjs';
import { PostgresMasClientResourceRegistry } from './postgres-mas-client-resource-registry.mjs';
import { PostgresMasRequestReplayRegistry } from './postgres-mas-request-replay-registry.mjs';
import { PostgresMasTenantOrganisationRegistry } from './postgres-mas-tenant-organisation-registry.mjs';
import { PostgresDiiMasRegistrationRepository } from './postgres-dii-mas-registration-repository.mjs';
import { createPostgresMasSubjectAuthorizers } from './postgres-mas-subject-authorizers.mjs';
const digest=value=>createHash('sha256').update(value,'utf8').digest();
const identityFromRow=row=>row?({id:row.id,email:row.email_normalized,displayName:row.display_name,passwordHash:row.password_hash,status:row.status,createdAt:new Date(row.created_at).toISOString(),updatedAt:new Date(row.updated_at).toISOString(),emailVerifiedAt:row.email_verified_at?new Date(row.email_verified_at).toISOString():null}):null;
export class PostgresIdentityRepository {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async healthCheck(){try{await this.pool.query('SELECT 1 FROM identities LIMIT 1');return true}catch{return false}}
 async create({email,displayName,passwordHash}){try{const{rows}=await this.pool.query('INSERT INTO identities(id,email,email_normalized,display_name,password_hash) VALUES($1,$2,$2,$3,$4) RETURNING *',[createIdentityId(),email,displayName,passwordHash]);return identityFromRow(rows[0])}catch(error){if(error?.code==='23505')throw Object.assign(new Error('An identity already exists for this email address.'),{code:'IDENTITY_EXISTS'});throw error}}
 async findByEmail(email){const{rows}=await this.pool.query('SELECT * FROM identities WHERE email_normalized=$1 LIMIT 1',[email]);return identityFromRow(rows[0])}
 async findById(id){const{rows}=await this.pool.query('SELECT * FROM identities WHERE id=$1 LIMIT 1',[id]);return identityFromRow(rows[0])}
 async updateProfile(id,patch){const{rows}=await this.pool.query('UPDATE identities SET display_name=$2,updated_at=now() WHERE id=$1 RETURNING *',[id,patch.displayName]);return identityFromRow(rows[0])}
 async setStatus(id,status){if(!['active','suspended','closed'].includes(status))throw fail('Identity status is invalid.','INVALID_STATUS');const client=await this.pool.connect();try{await client.query('BEGIN');const current=await client.query('SELECT id FROM identities WHERE id=$1 FOR UPDATE',[id]);if(!current.rows[0]){await client.query('COMMIT');return null}const{rows}=await client.query('UPDATE identities SET status=$2,updated_at=now() WHERE id=$1 RETURNING *',[id,status]);if(status!=='active'){await client.query('UPDATE applications SET token_version=token_version+1,updated_at=now() WHERE owner_identity_id=$1',[id]);await client.query('UPDATE service_identities s SET token_version=token_version+1,updated_at=now() FROM organisations o WHERE o.id=s.organisation_id AND o.owner_identity_id=$1',[id]);await client.query("UPDATE identity_sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE identity_id=$1 AND revoked_at IS NULL",[id]);await client.query("DELETE FROM oauth_pending_consents WHERE identity_id=$1",[id]);await client.query("DELETE FROM oauth_authorization_codes WHERE identity_id=$1 AND redeemed_at IS NULL",[id]);await client.query("UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE identity_id=$1 AND revoked_at IS NULL",[id]);await client.query("UPDATE oauth_consents SET revoked_at=COALESCE(revoked_at,now()) WHERE identity_id=$1 AND revoked_at IS NULL",[id]);await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at)
 SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens
 WHERE identity_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[id]);}await client.query('COMMIT');return identityFromRow(rows[0])}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
}
export class PostgresSessionService {
 constructor(pool,{ttlSeconds=3600,now=()=>Date.now()}={}){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');if(!Number.isSafeInteger(ttlSeconds)||ttlSeconds<60||ttlSeconds>86400)throw new TypeError('Session lifetime must be between 60 and 86400 seconds.');this.pool=pool;this.ttlSeconds=ttlSeconds;this.now=now}
 async create(identityId){const token=randomBytes(32).toString('base64url'),createdAt=this.now(),expiresAt=createdAt+this.ttlSeconds*1000,client=await this.pool.connect();try{await client.query('BEGIN');const identity=await client.query("SELECT id FROM identities WHERE id=$1 AND status='active' FOR SHARE",[identityId]);if(!identity.rows[0])throw fail('An active identity is required to create a session.','IDENTITY_NOT_ACTIVE');await client.query('INSERT INTO identity_sessions(token_hash,identity_id,created_at,expires_at) VALUES($1,$2,$3,$4)',[digest(token),identityId,new Date(createdAt),new Date(expiresAt)]);await client.query('COMMIT');return{token,createdAt:new Date(createdAt).toISOString(),expiresAt:new Date(expiresAt).toISOString()}}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async get(token){if(typeof token!=='string'||token.length<32||token.length>128)return null;const{rows}=await this.pool.query("UPDATE identity_sessions s SET last_seen_at=now() FROM identities i WHERE s.identity_id=i.id AND i.status='active' AND s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now() RETURNING s.identity_id,s.created_at,s.expires_at,s.last_seen_at",[digest(token)]);const row=rows[0];return row?{identityId:row.identity_id,authTime:new Date(row.created_at).toISOString(),lastSeenAt:new Date(row.last_seen_at).toISOString(),expiresAt:new Date(row.expires_at).toISOString()}:null}
 async revoke(token){if(typeof token!=='string')return false;const{rowCount}=await this.pool.query('UPDATE identity_sessions SET revoked_at=now() WHERE token_hash=$1 AND revoked_at IS NULL',[digest(token)]);return rowCount>0}
 async revokeAllForIdentity(identityId){const{rowCount}=await this.pool.query('UPDATE identity_sessions SET revoked_at=now() WHERE identity_id=$1 AND revoked_at IS NULL',[identityId]);return rowCount??0}
}
function readPostgresCaFile(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) {
    throw new Error('IDENTITY_POSTGRES_SSL_CA_FILE must be an absolute path.');
  }
  let descriptor;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(descriptor);
    if (!stat.isFile() || (stat.mode & 0o222) !== 0 || stat.size < 1 || stat.size > 1024 * 1024) {
      throw new Error('IDENTITY_POSTGRES_SSL_CA_FILE must be a non-writable regular file no larger than 1 MiB.');
    }
    const ca = readFileSync(descriptor, 'utf8');
    if (!ca.includes('-----BEGIN CERTIFICATE-----') || !ca.includes('-----END CERTIFICATE-----')) {
      throw new Error('IDENTITY_POSTGRES_SSL_CA_FILE must contain a PEM-encoded CA certificate.');
    }
    return ca;
  } catch (error) {
    if (error?.message?.startsWith('IDENTITY_POSTGRES_SSL_CA_FILE')) throw error;
    throw new Error('Unable to safely read IDENTITY_POSTGRES_SSL_CA_FILE.');
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function postgresTlsConfiguration(connectionString, env = process.env) {
  const parsed = new URL(connectionString);
  if (env.IDENTITY_RUNTIME_PROFILE === 'first-party-production') {
    for (const option of ['sslmode','sslrootcert','sslcert','sslkey','sslpassword']) {
      if (parsed.searchParams.has(option)) {
        throw new Error('First-party production PostgreSQL URLs must not contain ' + option + '; configure certificate verification through DII PostgreSQL TLS settings.');
      }
    }
  }
  const local = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
  const isolatedStaging = env.NODE_ENV === 'staging' &&
    env.IDENTITY_POSTGRES_SSL === 'false' &&
    parsed.hostname === 'identity-db';
  if (local || isolatedStaging) return false;

  const inlineCa = env.IDENTITY_POSTGRES_SSL_CA;
  const caFile = env.IDENTITY_POSTGRES_SSL_CA_FILE;
  if (inlineCa !== undefined && caFile !== undefined) {
    throw new Error('Configure only one of IDENTITY_POSTGRES_SSL_CA or IDENTITY_POSTGRES_SSL_CA_FILE.');
  }
  if (inlineCa !== undefined && (typeof inlineCa !== 'string' || !inlineCa.includes('-----BEGIN CERTIFICATE-----') ||
      !inlineCa.includes('-----END CERTIFICATE-----'))) {
    throw new Error('IDENTITY_POSTGRES_SSL_CA must contain a PEM-encoded CA certificate.');
  }
  const ca = caFile !== undefined ? readPostgresCaFile(caFile) : inlineCa;
  const options = ca ? { rejectUnauthorized: true, ca } : { rejectUnauthorized: true };
  const servername = env.IDENTITY_POSTGRES_SSL_SERVERNAME;
  if (servername !== undefined) {
    if (typeof servername !== 'string' || servername.length > 253 ||
        !/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(servername) ||
        servername.includes('..')) {
      throw new Error('IDENTITY_POSTGRES_SSL_SERVERNAME must be a valid DNS hostname.');
    }
    options.servername = servername;
    options.checkServerIdentity = (_proxyHostname, certificate) =>
      checkServerIdentity(servername, certificate);
  }
  return options;
}

export async function createPostgresPool({connectionString=process.env.DATABASE_URL,max=10,env=process.env}={}) {
  if (typeof connectionString !== 'string' || !connectionString) throw new Error('DATABASE_URL is required for PostgreSQL persistence.');
  const { Pool } = await import('pg');
  return new Pool({
    connectionString, max, connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000,
    ssl: postgresTlsConfiguration(connectionString, env),
  });
}
export async function verifyPostgres(pool){const{rows}=await pool.query("SELECT current_database() AS database,current_user AS role,current_setting('server_version') AS version");return rows[0]}

import { timingSafeEqual } from 'node:crypto';
import { validateRedirectUris } from './application-registry.mjs';
import { ALL_PERMISSIONS } from './permissions.mjs';
const OIDC_APP_SCOPES=['openid','profile','email','offline_access'];
function validateAppScopes(scopes){if(!Array.isArray(scopes)||scopes.length>ALL_PERMISSIONS.length||new Set(scopes).size!==scopes.length||scopes.some(scope=>!ALL_PERMISSIONS.includes(scope)&&!OIDC_APP_SCOPES.includes(scope)))throw fail('Application scopes must be unique permissions from the central catalogue.','INVALID_APPLICATION_SCOPES');return [...scopes]}

const fail=(message,code)=>Object.assign(new Error(message),{code});
async function lockActiveOAuthParties(client,identityId,clientId){
 const application=await client.query("SELECT owner_identity_id,scopes,token_version FROM applications WHERE client_id=$1 AND status='active' FOR SHARE",[clientId]);
 if(!application.rows[0])throw fail('An active OAuth client is required.','INVALID_CLIENT');
 const identityIds=[...new Set([identityId,application.rows[0].owner_identity_id])].sort();
 const active=await client.query("SELECT id FROM identities WHERE id=ANY($1::text[]) AND status='active' ORDER BY id FOR SHARE",[identityIds]);
 if(active.rows.length!==identityIds.length)throw fail('An active identity is required for OAuth state.','IDENTITY_NOT_ACTIVE');
 return application.rows[0];
}
const applicationFromRow=row=>row?({
 id:row.client_id,clientId:row.client_id,ownerIdentityId:row.owner_identity_id,name:row.name,
 type:row.client_type,redirectUris:row.redirect_uris,scopes:row.scopes,
 status:row.status,tokenVersion:Number(row.token_version??1),createdAt:new Date(row.created_at).toISOString(),updatedAt:new Date(row.updated_at).toISOString(),
}):null;
export class PostgresApplicationRegistry {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async create({ownerIdentityId,name,type,redirectUris,scopes=[]}) {
  if(typeof name!=='string'||name.trim().length<2||name.trim().length>100)throw fail('Application name must contain 2 to 100 characters.','INVALID_APPLICATION_NAME');
  if(!['public','confidential'].includes(type))throw fail('Application type must be public or confidential.','INVALID_APPLICATION_TYPE');
  const uris=validateRedirectUris(redirectUris),grants=validateAppScopes(scopes),secret=type==='confidential'?randomBytes(32).toString('base64url'):null;
  const clientId='mdi_app_'+randomBytes(16).toString('hex');
  try {
   const {rows}=await this.pool.query('INSERT INTO applications(client_id,owner_identity_id,name,client_type,redirect_uris,scopes,secret_hash) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7) RETURNING *',
    [clientId,ownerIdentityId,name.trim(),type,JSON.stringify(uris),grants,secret?digest(secret):null]);
   return {application:applicationFromRow(rows[0]),clientSecret:secret};
  } catch(error){if(error?.code==='23503')throw fail('An active owner identity is required.','IDENTITY_NOT_FOUND');throw error}
 }
 async list(owner){const{rows}=await this.pool.query('SELECT * FROM applications WHERE owner_identity_id=$1 ORDER BY created_at DESC',[owner]);return rows.map(applicationFromRow)}
 async find(id){const{rows}=await this.pool.query("SELECT a.* FROM applications a JOIN identities owner ON owner.id=a.owner_identity_id AND owner.status='active' WHERE a.client_id=$1 LIMIT 1",[id]);return applicationFromRow(rows[0])}
 async authenticate(id,secret){if(typeof secret!=='string')return null;const{rows}=await this.pool.query("SELECT a.* FROM applications a JOIN identities owner ON owner.id=a.owner_identity_id AND owner.status='active' WHERE a.client_id=$1 AND a.status='active' AND a.client_type='confidential' AND a.secret_hash IS NOT NULL LIMIT 1",[id]);const row=rows[0];if(!row)return null;const actual=digest(secret),expected=Buffer.from(row.secret_hash);return actual.length===expected.length&&timingSafeEqual(actual,expected)?applicationFromRow(row):null}
 async updateScopes(id,owner,scopes){
  const grants=validateAppScopes(scopes),client=await this.pool.connect();
  try {
   await client.query('BEGIN');
   const current=await client.query("SELECT * FROM applications WHERE client_id=$1 AND owner_identity_id=$2 AND status='active' FOR UPDATE",[id,owner]);
   if(!current.rows[0]){await client.query('COMMIT');return null;}
   const prior=current.rows[0].scopes??[];
   if(prior.length===grants.length&&prior.every((scope,index)=>scope===grants[index])){await client.query('COMMIT');return applicationFromRow(current.rows[0]);}
   const updated=await client.query("UPDATE applications SET scopes=$3,token_version=token_version+1,updated_at=now() WHERE client_id=$1 AND owner_identity_id=$2 RETURNING *",[id,owner,grants]);
   await client.query('DELETE FROM oauth_pending_consents WHERE client_id=$1',[id]);
   await client.query('DELETE FROM oauth_authorization_codes WHERE client_id=$1 AND redeemed_at IS NULL',[id]);
   await client.query('DELETE FROM oauth_consents WHERE client_id=$1',[id]);
   await client.query('UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE client_id=$1 AND revoked_at IS NULL',[id]);
   await client.query("INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at) SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens WHERE client_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING",[id]);
   await client.query('COMMIT');
   return applicationFromRow(updated.rows[0]);
  } catch(error){await client.query('ROLLBACK');throw error;} finally{client.release();}
 }
 async rotate(id,owner){const secret=randomBytes(32).toString('base64url');const{rows}=await this.pool.query("UPDATE applications SET secret_hash=$3,token_version=token_version+1,updated_at=now() WHERE client_id=$1 AND owner_identity_id=$2 AND client_type='confidential' AND status='active' RETURNING *",[id,owner,digest(secret)]);return rows[0]?{application:applicationFromRow(rows[0]),clientSecret:secret}:null}
 async revoke(id,owner){const client=await this.pool.connect();try{await client.query('BEGIN');const{rows}=await client.query("UPDATE applications SET status='revoked',secret_hash=NULL,token_version=token_version+1,updated_at=now() WHERE client_id=$1 AND owner_identity_id=$2 AND status='active' RETURNING client_id",[id,owner]);if(!rows[0]){await client.query('COMMIT');return false}await client.query("UPDATE oauth_consents SET revoked_at=COALESCE(revoked_at,now()) WHERE client_id=$1",[id]);await client.query("UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE client_id=$1 AND revoked_at IS NULL",[id]);await client.query('DELETE FROM oauth_pending_consents WHERE client_id=$1',[id]);await client.query('DELETE FROM oauth_authorization_codes WHERE client_id=$1 AND redeemed_at IS NULL',[id]);await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at)
 SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens
 WHERE client_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[id]);await client.query('COMMIT');return true}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
}

const organisationFromRow=row=>row?({id:row.id,name:row.name,status:row.status,createdAt:new Date(row.created_at).toISOString(),updatedAt:new Date(row.updated_at).toISOString()}):null;
const membershipFromRow=row=>row?({identityId:row.identity_id,role:row.role,status:row.status,joinedAt:new Date(row.joined_at).toISOString()}):null;
export class PostgresOrganisationRegistry {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async healthCheck(){try{await this.pool.query('SELECT 1 FROM organisations LIMIT 1');return true}catch{return false}}
 async create({name,ownerIdentityId}) {
  if(typeof name!=='string'||name.trim().length<2||name.trim().length>120)throw fail('Organisation name must contain 2 to 120 characters.','INVALID_ORGANISATION_NAME');
  const id='mdi_org_'+randomBytes(16).toString('hex'),client=await this.pool.connect();
  try {
   await client.query('BEGIN');
   const{rows}=await client.query('INSERT INTO organisations(id,name,owner_identity_id) VALUES($1,$2,$3) RETURNING *',[id,name.trim(),ownerIdentityId]);
   await client.query("INSERT INTO organisation_memberships(organisation_id,identity_id,role,status) VALUES($1,$2,'owner','active')",[id,ownerIdentityId]);
   await client.query('COMMIT');return organisationFromRow(rows[0]);
  } catch(error){await client.query('ROLLBACK');throw error} finally{client.release()}
 }
 async find(id){const{rows}=await this.pool.query('SELECT * FROM organisations WHERE id=$1 LIMIT 1',[id]);return organisationFromRow(rows[0])}
 async listForIdentity(id){const{rows}=await this.pool.query("SELECT o.* FROM organisations o JOIN organisation_memberships m ON m.organisation_id=o.id WHERE m.identity_id=$1 AND m.status='active' ORDER BY o.created_at DESC",[id]);return rows.map(organisationFromRow)}
 async membership(org,id){const{rows}=await this.pool.query('SELECT * FROM organisation_memberships WHERE organisation_id=$1 AND identity_id=$2 LIMIT 1',[org,id]);return membershipFromRow(rows[0])}
 async members(org){const{rows}=await this.pool.query('SELECT * FROM organisation_memberships WHERE organisation_id=$1 ORDER BY joined_at',[org]);if(!rows.length){const exists=await this.find(org);return exists?[]:null}return rows.map(membershipFromRow)}
 async addMember(org,id,role){try{const{rows}=await this.pool.query("INSERT INTO organisation_memberships(organisation_id,identity_id,role,status) VALUES($1,$2,$3,'active') RETURNING *",[org,id,role]);return membershipFromRow(rows[0])}catch(error){if(error?.code==='23505')throw fail('Identity is already a member.','MEMBERSHIP_EXISTS');if(error?.code==='23503')throw fail('Organisation or active identity was not found.','IDENTITY_NOT_FOUND');throw error}}
 async updateRole(org,id,role){const{rows}=await this.pool.query("UPDATE organisation_memberships SET role=$3,updated_at=now() WHERE organisation_id=$1 AND identity_id=$2 AND role<>'owner' RETURNING *",[org,id,role]);if(rows[0])return membershipFromRow(rows[0]);const existing=await this.membership(org,id);if(existing?.role==='owner')throw fail('Owner role cannot be reassigned here.','OWNER_ROLE_PROTECTED');return null}
 async removeMember(org,id){const{rows}=await this.pool.query("DELETE FROM organisation_memberships WHERE organisation_id=$1 AND identity_id=$2 AND role<>'owner' RETURNING identity_id",[org,id]);if(rows.length)return true;const existing=await this.membership(org,id);if(existing?.role==='owner')throw fail('Organisation owner cannot be removed.','OWNER_ROLE_PROTECTED');return false}
}

const serviceIdentityFromRow=row=>row?({id:row.id,organisationId:row.organisation_id,name:row.name,scopes:row.scopes,status:row.status,tokenVersion:Number(row.token_version??1),createdAt:new Date(row.created_at).toISOString(),updatedAt:new Date(row.updated_at).toISOString()}):null;
export class PostgresServiceIdentityRegistry {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async healthCheck(){try{await this.pool.query('SELECT 1 FROM service_identities LIMIT 1');return true}catch{return false}}
 async create({organisationId,name,scopes}){if(!/^mdi_org_[a-f0-9]{32}$/.test(organisationId??''))throw fail('Valid organisation ID required.','INVALID_ORGANISATION_ID');if(typeof name!=='string'||name.trim().length<2||name.trim().length>100)throw fail('Service identity name must contain 2 to 100 characters.','INVALID_SERVICE_IDENTITY_NAME');if(!Array.isArray(scopes)||scopes.length<1||scopes.length>20||new Set(scopes).size!==scopes.length||scopes.some(s=>typeof s!=='string'||!ALL_PERMISSIONS.includes(s)))throw fail('Provide 1 to 20 unique scopes.','INVALID_SERVICE_SCOPES');const id='mdi_svc_'+randomBytes(16).toString('hex'),secret=randomBytes(32).toString('base64url');const{rows}=await this.pool.query("INSERT INTO service_identities(id,organisation_id,name,scopes,secret_hash) VALUES($1,$2,$3,$4,$5) RETURNING *",[id,organisationId,name.trim(),scopes,digest(secret)]);return{serviceIdentity:serviceIdentityFromRow(rows[0]),clientSecret:secret}}
 async list(org){const{rows}=await this.pool.query("SELECT s.* FROM service_identities s JOIN organisations o ON o.id=s.organisation_id AND o.status='active' JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active' WHERE s.organisation_id=$1 ORDER BY s.created_at DESC",[org]);return rows.map(serviceIdentityFromRow)}
 async find(id){const{rows}=await this.pool.query("SELECT s.* FROM service_identities s JOIN organisations o ON o.id=s.organisation_id AND o.status='active' JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active' WHERE s.id=$1 LIMIT 1",[id]);return serviceIdentityFromRow(rows[0])}
 async authenticate(id,secret){if(typeof secret!=='string')return null;const{rows}=await this.pool.query("SELECT s.* FROM service_identities s JOIN organisations o ON o.id=s.organisation_id AND o.status='active' JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active' WHERE s.id=$1 AND s.status='active' AND s.secret_hash IS NOT NULL LIMIT 1",[id]);const row=rows[0];if(!row)return null;const actual=digest(secret),expected=Buffer.from(row.secret_hash);return actual.length===expected.length&&timingSafeEqual(actual,expected)?serviceIdentityFromRow(row):null}
 async updateScopes(id,org,scopes){if(!Array.isArray(scopes)||scopes.length<1||scopes.length>20||new Set(scopes).size!==scopes.length||scopes.some(scope=>typeof scope!=='string'||!ALL_PERMISSIONS.includes(scope)))throw fail('Provide 1 to 20 unique scopes.','INVALID_SERVICE_SCOPES');const{rows}=await this.pool.query("UPDATE service_identities s SET scopes=$3,token_version=s.token_version+1,updated_at=now() FROM organisations o JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active' WHERE s.id=$1 AND s.organisation_id=$2 AND o.id=s.organisation_id AND o.status='active' AND s.status='active' RETURNING s.*",[id,org,scopes]);return serviceIdentityFromRow(rows[0])}
 async rotate(id,org){const secret=randomBytes(32).toString('base64url');const{rows}=await this.pool.query("UPDATE service_identities s SET secret_hash=$3,token_version=s.token_version+1,updated_at=now() FROM organisations o JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active' WHERE s.id=$1 AND s.organisation_id=$2 AND o.id=s.organisation_id AND o.status='active' AND s.status='active' RETURNING s.*",[id,org,digest(secret)]);return rows[0]?{serviceIdentity:serviceIdentityFromRow(rows[0]),clientSecret:secret}:null}
 async revoke(id,org){const{rowCount}=await this.pool.query("UPDATE service_identities s SET status='revoked',secret_hash=NULL,token_version=s.token_version+1,updated_at=now() FROM organisations o JOIN identities owner ON owner.id=o.owner_identity_id AND owner.status='active' WHERE s.id=$1 AND s.organisation_id=$2 AND o.id=s.organisation_id AND o.status='active' AND s.status='active'",[id,org]);return rowCount>0}
}

const resourceFromRow=row=>row?({id:row.id,ownerIdentityId:row.owner_identity_id,name:row.name,audience:row.audience,clientIds:row.client_ids,scopes:row.scopes,status:row.status,createdAt:new Date(row.created_at).toISOString(),updatedAt:new Date(row.updated_at).toISOString()}):null;
export class PostgresFederationRegistry {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async create({ownerIdentityId,name,audience,clientIds,scopes}){const id='mdi_res_'+randomBytes(16).toString('hex');try{const{rows}=await this.pool.query("INSERT INTO federation_resources(id,owner_identity_id,name,audience,client_ids,scopes) VALUES($1,$2,$3,$4,$5,$6) RETURNING *",[id,ownerIdentityId,name.trim(),audience,clientIds,scopes]);return resourceFromRow(rows[0])}catch(error){if(error?.code==='23505')throw fail('An active resource server already owns this audience.','RESOURCE_AUDIENCE_EXISTS');throw error}}
 async list(ownerIdentityId){const{rows}=await this.pool.query('SELECT * FROM federation_resources WHERE owner_identity_id=$1 ORDER BY created_at DESC',[ownerIdentityId]);return rows.map(resourceFromRow)}
 async find(id){const{rows}=await this.pool.query('SELECT * FROM federation_resources WHERE id=$1 LIMIT 1',[id]);return resourceFromRow(rows[0])}
 async findByAudience(audience){const{rows}=await this.pool.query("SELECT * FROM federation_resources WHERE audience=$1 ORDER BY (status='active') DESC,created_at DESC LIMIT 1",[audience]);return resourceFromRow(rows[0])}
 async revoke(id,ownerIdentityId){const{rowCount}=await this.pool.query("UPDATE federation_resources SET status='revoked',updated_at=now() WHERE id=$1 AND owner_identity_id=$2 AND status='active'",[id,ownerIdentityId]);return rowCount>0}
}

export class PostgresOAuthStateStore {
 constructor(pool,{now=()=>Date.now()}={}){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool;this.now=now}
 async listConsents(identityId){const{rows}=await this.pool.query("SELECT c.client_id,a.name,c.scopes,c.granted_at FROM oauth_consents c JOIN applications a ON a.client_id=c.client_id AND a.status='active' JOIN identities owner ON owner.id=a.owner_identity_id AND owner.status='active' WHERE c.identity_id=$1 AND c.revoked_at IS NULL ORDER BY c.granted_at DESC",[identityId]);return rows.map(row=>({clientId:row.client_id,clientName:row.name,scopes:row.scopes,grantedAt:new Date(row.granted_at).toISOString()}))}
 async getConsent(identityId,clientId){const{rows}=await this.pool.query('SELECT scopes FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL LIMIT 1',[identityId,clientId]);return rows[0]?.scopes??[]}
 async saveConsent(identityId,clientId,scopes){const client=await this.pool.connect();try{await client.query('BEGIN');await lockActiveOAuthParties(client,identityId,clientId);await client.query(`INSERT INTO oauth_consents(identity_id,client_id,scopes) VALUES($1,$2,$3)
  ON CONFLICT(identity_id,client_id) DO UPDATE SET scopes=CASE WHEN oauth_consents.revoked_at IS NULL THEN ARRAY(SELECT DISTINCT unnest(oauth_consents.scopes||EXCLUDED.scopes)) ELSE EXCLUDED.scopes END,granted_at=now(),revoked_at=NULL`,[identityId,clientId,scopes]);await client.query('COMMIT')}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async createPending(requestHash,request,expiresAt){const client=await this.pool.connect();try{await client.query('BEGIN');await lockActiveOAuthParties(client,request.identityId,request.clientId);await client.query('INSERT INTO oauth_pending_consents(request_hash,identity_id,client_id,payload,expires_at) VALUES($1,$2,$3,$4::jsonb,$5)',[requestHash,request.identityId,request.clientId,JSON.stringify(request),new Date(expiresAt*1000)]);await client.query('COMMIT')}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async consumePending(requestHash,identityId){const{rows}=await this.pool.query('DELETE FROM oauth_pending_consents WHERE request_hash=$1 AND identity_id=$2 RETURNING payload,expires_at',[requestHash,identityId]);const row=rows[0];if(!row||new Date(row.expires_at).getTime()<=this.now())return null;return row.payload}
 async createAuthorizationCode(codeHash,record){const client=await this.pool.connect();try{await client.query('BEGIN');const activeApplication=await lockActiveOAuthParties(client,record.identityId,record.clientId);if(Number(activeApplication.token_version)!==(record.clientVersion??1))throw fail('OAuth client permissions changed before authorization-code creation.','INVALID_GRANT');const consent=await client.query('SELECT scopes FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL FOR SHARE',[record.identityId,record.clientId]);if(!consent.rows[0]||record.scopes.some(scope=>!consent.rows[0].scopes.includes(scope)))throw fail('Active consent is required to create an authorization code.','INVALID_CONSENT');await client.query('INSERT INTO oauth_authorization_codes(code_hash,client_id,identity_id,redirect_uri,scopes,code_challenge,nonce,auth_time,expires_at,client_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',[codeHash,record.clientId,record.identityId,record.redirectUri,record.scopes,record.codeChallenge,record.nonce,new Date(record.authTime*1000),new Date(record.expiresAt*1000),record.clientVersion??1]);await client.query('COMMIT')}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async getAuthorizationCodeChallenge(codeHash,expectedClientId,expectedRedirectUri){const{rows}=await this.pool.query('SELECT code_challenge FROM oauth_authorization_codes WHERE code_hash=$1 AND client_id=$2 AND redirect_uri=$3 AND redeemed_at IS NULL AND expires_at>now() LIMIT 1',[codeHash,expectedClientId,expectedRedirectUri]);return rows[0]?.code_challenge??null}
 async redeemAuthorizationCode(codeHash,expectedClientId,expectedRedirectUri,expectedCodeChallenge){if(typeof expectedClientId!=='string'||typeof expectedRedirectUri!=='string'||typeof expectedCodeChallenge!=='string')throw new TypeError('Expected client, redirect URI and verified PKCE challenge are required for authorization-code redemption.');const client=await this.pool.connect();try{await client.query('BEGIN');const candidate=await client.query('SELECT identity_id,client_id,scopes,code_challenge,client_version FROM oauth_authorization_codes WHERE code_hash=$1 AND client_id=$2 AND redirect_uri=$3 AND redeemed_at IS NULL AND expires_at>now()',[codeHash,expectedClientId,expectedRedirectUri]);if(!candidate.rows[0]||candidate.rows[0].code_challenge!==expectedCodeChallenge){await client.query('COMMIT');return null}const activeApplication=await lockActiveOAuthParties(client,candidate.rows[0].identity_id,candidate.rows[0].client_id);if(Number(candidate.rows[0].client_version??1)!==Number(activeApplication.token_version)){await client.query('COMMIT');return null}const consent=await client.query('SELECT scopes FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL FOR SHARE',[candidate.rows[0].identity_id,candidate.rows[0].client_id]);if(!consent.rows[0]||candidate.rows[0].scopes.some(scope=>!consent.rows[0].scopes.includes(scope))){await client.query('COMMIT');return null}const{rows}=await client.query('UPDATE oauth_authorization_codes SET redeemed_at=now() WHERE code_hash=$1 AND client_id=$2 AND redirect_uri=$3 AND code_challenge=$4 AND redeemed_at IS NULL AND expires_at>now() RETURNING client_id,identity_id,redirect_uri,scopes,code_challenge,nonce,auth_time,expires_at,client_version',[codeHash,expectedClientId,expectedRedirectUri,expectedCodeChallenge]);await client.query('COMMIT');const row=rows[0];return row?{clientId:row.client_id,identityId:row.identity_id,redirectUri:row.redirect_uri,scopes:row.scopes,codeChallenge:row.code_challenge,nonce:row.nonce,clientVersion:Number(row.client_version??1),authTime:Math.floor(new Date(row.auth_time).getTime()/1000),expiresAt:Math.floor(new Date(row.expires_at).getTime()/1000)}:null}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async recordIssuedToken(jti,identityId,clientId,expiresAt,familyId=null){const client=await this.pool.connect();try{await client.query('BEGIN');await lockActiveOAuthParties(client,identityId,clientId);const consent=await client.query('SELECT 1 FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL FOR SHARE',[identityId,clientId]);if(!consent.rows[0])throw Object.assign(new Error('OIDC consent has been revoked.'),{code:'INVALID_CONSENT'});if(familyId!==null){const family=await client.query("SELECT token_hash FROM oauth_refresh_tokens WHERE family_id=$1 AND revoked_at IS NULL AND expires_at>now() FOR SHARE",[familyId]);if(!family.rows.length)throw fail('Refresh-token family is no longer active.','INVALID_GRANT')}await client.query('INSERT INTO oauth_issued_tokens(jti,identity_id,client_id,expires_at,refresh_family_id) VALUES($1,$2,$3,$4,$5)',[jti,identityId,clientId,new Date(expiresAt*1000),familyId]);await client.query('COMMIT')}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async createRefreshToken({tokenHash,familyId,identityId,clientId,scopes,authTime,expiresAt,jti,accessExpiresAt,clientVersion=1}) {
  if((jti===undefined)!==(accessExpiresAt===undefined))throw new TypeError('Refresh-token issuance requires both access-token identifiers and expiry.');
  const client=await this.pool.connect();
  try {
   await client.query('BEGIN');
   const activeApplication=await lockActiveOAuthParties(client,identityId,clientId);
   if(Number(activeApplication.token_version)!==clientVersion)throw fail('OAuth client permissions changed during token issuance.','INVALID_GRANT');
   const consent=await client.query('SELECT scopes FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL FOR SHARE',[identityId,clientId]);
   if(!consent.rows[0]||scopes.some(scope=>!consent.rows[0].scopes.includes(scope)))throw fail('Active consent is required to issue a refresh token.','INVALID_CONSENT');
   await client.query('INSERT INTO oauth_refresh_tokens(token_hash,family_id,identity_id,client_id,scopes,auth_time,expires_at,client_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[tokenHash,familyId,identityId,clientId,scopes,new Date(authTime*1000),new Date(expiresAt*1000),clientVersion]);
   if(jti!==undefined)await client.query('INSERT INTO oauth_issued_tokens(jti,identity_id,client_id,expires_at,refresh_family_id) VALUES($1,$2,$3,$4,$5)',[jti,identityId,clientId,new Date(accessExpiresAt*1000),familyId]);
   await client.query('COMMIT');
   return true;
  } catch(error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
 }
 async rotateRefreshToken({tokenHash,newTokenHash,expiresAt,now,expectedClientId,requestedScopes}) {
  const client=await this.pool.connect();
  try {
   await client.query('BEGIN');
   const candidate=await client.query('SELECT identity_id,client_id FROM oauth_refresh_tokens WHERE token_hash=$1',[tokenHash]);
   if(!candidate.rows[0]||candidate.rows[0].client_id!==expectedClientId){await client.query('COMMIT');return {status:'invalid'};}
   let activeApplication;
   try { activeApplication=await lockActiveOAuthParties(client,candidate.rows[0].identity_id,candidate.rows[0].client_id); }
   catch(error) { if(error?.code==='INVALID_CLIENT'||error?.code==='IDENTITY_NOT_ACTIVE'){await client.query('COMMIT');return {status:'invalid'};} throw error; }
   const consent=await client.query('SELECT scopes FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL FOR SHARE',[candidate.rows[0].identity_id,candidate.rows[0].client_id]);
   const found=await client.query('SELECT family_id,identity_id,client_id,scopes,auth_time,expires_at,client_version,consumed_at,revoked_at FROM oauth_refresh_tokens WHERE token_hash=$1 AND client_id=$2 FOR UPDATE',[tokenHash,expectedClientId]);
   const row=found.rows[0];
   if(!row){await client.query('COMMIT');return {status:'invalid'};}
   if(Number(row.client_version??1)!==Number(activeApplication.token_version)){await client.query('UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE family_id=$1',[row.family_id]);await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at) SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens WHERE refresh_family_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[row.family_id]);await client.query('COMMIT');return {status:'client_changed'};}
   if(row.consumed_at||row.revoked_at) {
    await client.query('UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE family_id=$1',[row.family_id]);
    await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at)
      SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens
      WHERE refresh_family_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[row.family_id]);
    await client.query('COMMIT');
    return {status:'replay'};
   }
   if(requestedScopes&&requestedScopes.some(scope=>!row.scopes.includes(scope))){await client.query('COMMIT');return {status:'invalid_scope'};}
   if(row.scopes.some(scope=>!['openid','profile','email','offline_access'].includes(scope)&&!activeApplication.scopes.includes(scope))){await client.query('UPDATE oauth_refresh_tokens SET revoked_at=now() WHERE family_id=$1',[row.family_id]);await client.query('COMMIT');return {status:'invalid_scope'};}
   if(new Date(row.expires_at).getTime()<=now*1000){await client.query('COMMIT');return {status:'expired'};}
   if(!consent.rows[0]||row.scopes.some(scope=>!consent.rows[0].scopes.includes(scope))) {
    await client.query('UPDATE oauth_refresh_tokens SET revoked_at=now() WHERE family_id=$1',[row.family_id]);
    await client.query('COMMIT');
    return {status:'consent_revoked'};
   }
   const consumed=await client.query('UPDATE oauth_refresh_tokens SET consumed_at=now() WHERE token_hash=$1 AND consumed_at IS NULL AND revoked_at IS NULL RETURNING token_hash',[tokenHash]);
   if(!consumed.rows[0]) {
    await client.query('UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE family_id=$1',[row.family_id]);
    await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at)
      SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens
      WHERE refresh_family_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[row.family_id]);
    await client.query('COMMIT');
    return {status:'replay'};
   }
   await client.query('INSERT INTO oauth_refresh_tokens(token_hash,family_id,identity_id,client_id,scopes,auth_time,expires_at,client_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[newTokenHash,row.family_id,row.identity_id,row.client_id,row.scopes,row.auth_time,row.expires_at,row.client_version]);
   await client.query('COMMIT');
   return {status:'rotated',familyId:row.family_id,identityId:row.identity_id,clientId:row.client_id,scopes:row.scopes,authTime:Math.floor(new Date(row.auth_time).getTime()/1000),clientVersion:Number(row.client_version??1)};
  } catch(error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
 }
 async revokeRefreshToken(tokenHash,clientId) {
  const client=await this.pool.connect();
  try {
   await client.query('BEGIN');
   const candidate=await client.query('SELECT identity_id FROM oauth_refresh_tokens WHERE token_hash=$1 AND client_id=$2',[tokenHash,clientId]);
   if(!candidate.rows[0]){await client.query('COMMIT');return false;}
   await client.query('SELECT id FROM identities WHERE id=$1 FOR SHARE',[candidate.rows[0].identity_id]);
   const found=await client.query('SELECT family_id FROM oauth_refresh_tokens WHERE token_hash=$1 AND client_id=$2 FOR UPDATE',[tokenHash,clientId]);
   const row=found.rows[0];
   if(!row){await client.query('COMMIT');return false;}
   await client.query('UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE family_id=$1',[row.family_id]);
   await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at)
    SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens
    WHERE refresh_family_id=$1 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[row.family_id]);
   await client.query('COMMIT');
   return true;
  } catch(error) { await client.query('ROLLBACK'); throw error; } finally { client.release(); }
 }
 async isTokenRevoked(jti){const{rows}=await this.pool.query('SELECT 1 FROM oauth_token_revocations WHERE jti=$1 AND expires_at>now() LIMIT 1',[jti]);return rows.length>0}
 async revokeToken(jti,clientId,tokenUse,expiresAt){await this.pool.query('INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at) VALUES($1,$2,$3,$4) ON CONFLICT(jti) DO NOTHING',[jti,clientId,tokenUse,new Date(expiresAt*1000)])}
 async revokeConsent(identityId,clientId){const client=await this.pool.connect();try{await client.query('BEGIN');const deleted=await client.query('DELETE FROM oauth_consents WHERE identity_id=$1 AND client_id=$2 RETURNING identity_id',[identityId,clientId]);await client.query('DELETE FROM oauth_pending_consents WHERE identity_id=$1 AND client_id=$2',[identityId,clientId]);await client.query('DELETE FROM oauth_authorization_codes WHERE identity_id=$1 AND client_id=$2 AND redeemed_at IS NULL',[identityId,clientId]);await client.query('UPDATE oauth_refresh_tokens SET revoked_at=COALESCE(revoked_at,now()) WHERE identity_id=$1 AND client_id=$2 AND revoked_at IS NULL',[identityId,clientId]);await client.query(`INSERT INTO oauth_token_revocations(jti,client_id,token_use,expires_at)
  SELECT jti,client_id,'oidc_access',expires_at FROM oauth_issued_tokens
  WHERE identity_id=$1 AND client_id=$2 AND expires_at>now() ON CONFLICT(jti) DO NOTHING`,[identityId,clientId]);await client.query('COMMIT');return deleted.rowCount>0}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
}

const signingKeyFromRow=row=>row?({kid:row.kid,publicJwk:row.public_jwk,privateKeyReference:row.private_key_reference,status:row.status,createdAt:new Date(row.created_at).toISOString(),retiredAt:row.retired_at?new Date(row.retired_at).toISOString():null}):null;
export class PostgresSigningKeyRepository {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async create({kid,publicJwk,privateKeyReference,status='retiring'}){if(typeof kid!=='string'||!/^[A-Za-z0-9._-]{8,128}$/.test(kid))throw new TypeError('A valid signing key ID is required.');const allowedFields=['kty','crv','x','use','alg','kid'];if(!publicJwk||typeof publicJwk!=='object'||Array.isArray(publicJwk)||Object.keys(publicJwk).some(field=>!allowedFields.includes(field))||publicJwk.kty!=='OKP'||publicJwk.crv!=='Ed25519'||typeof publicJwk.x!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(publicJwk.x)||publicJwk.use!==undefined&&publicJwk.use!=='sig'||publicJwk.alg!==undefined&&publicJwk.alg!=='EdDSA'||publicJwk.kid!==undefined&&publicJwk.kid!==kid)throw new TypeError('Only a valid public Ed25519 JWK may be persisted.');try{createPublicKey({key:publicJwk,format:'jwk'});}catch{throw new TypeError('Only a valid public Ed25519 JWK may be persisted.');}if(typeof privateKeyReference!=='string'||privateKeyReference.length<8||privateKeyReference.length>512||privateKeyReference.toUpperCase().includes('PRIVATE KEY'))throw new TypeError('A secure external private-key reference is required.');if(!['active','retiring'].includes(status))throw new TypeError('Initial signing-key status must be active or retiring.');const{rows}=await this.pool.query('INSERT INTO oauth_signing_keys(kid,public_jwk,private_key_reference,status) VALUES($1,$2::jsonb,$3,$4) RETURNING *',[kid,JSON.stringify(publicJwk),privateKeyReference,status]);return signingKeyFromRow(rows[0])}
 async find(kid){const{rows}=await this.pool.query('SELECT * FROM oauth_signing_keys WHERE kid=$1 LIMIT 1',[kid]);return signingKeyFromRow(rows[0])}
 async list(){const{rows}=await this.pool.query("SELECT * FROM oauth_signing_keys ORDER BY created_at DESC");return rows.map(signingKeyFromRow)}
 async activate(kid){const client=await this.pool.connect();try{await client.query('BEGIN');const target=await client.query('SELECT * FROM oauth_signing_keys WHERE kid=$1 FOR UPDATE',[kid]);if(!target.rows[0]||target.rows[0].status==='revoked'){await client.query('ROLLBACK');return null}await client.query("UPDATE oauth_signing_keys SET status='retiring',retired_at=now() WHERE status='active' AND kid<>$1",[kid]);const{rows}=await client.query("UPDATE oauth_signing_keys SET status='active',retired_at=NULL WHERE kid=$1 RETURNING *",[kid]);await client.query('COMMIT');return signingKeyFromRow(rows[0])}catch(error){await client.query('ROLLBACK');throw error}finally{client.release()}}
 async revoke(kid){const{rows}=await this.pool.query("UPDATE oauth_signing_keys SET status='revoked',retired_at=COALESCE(retired_at,now()) WHERE kid=$1 AND status<>'revoked' RETURNING *",[kid]);return signingKeyFromRow(rows[0])}
}

const auditFromRow=row=>row?({eventId:String(row.event_id),actorIdentityId:row.actor_identity_id,eventType:row.event_type,subjectType:row.subject_type,subjectId:row.subject_id,requestId:row.request_id,ipAddress:row.ip_address,userAgent:row.user_agent,metadata:row.metadata,occurredAt:new Date(row.occurred_at).toISOString()}):null;
export class PostgresAuditEventRepository {
 constructor(pool){if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');this.pool=pool}
 async append({actorIdentityId=null,eventType,subjectType=null,subjectId=null,requestId=null,ipAddress=null,userAgent=null,metadata={}}){if(typeof eventType!=='string'||!/^[a-z][a-z0-9._:-]{1,99}$/.test(eventType))throw new TypeError('Audit event type is invalid.');for(const value of [subjectType,subjectId,requestId,userAgent])if(value!==null&&(typeof value!=='string'||value.length>512))throw new TypeError('Audit event attributes must be bounded strings.');if(!metadata||typeof metadata!=='object'||Array.isArray(metadata)||Buffer.byteLength(JSON.stringify(metadata))>16384)throw new TypeError('Audit metadata must be a JSON object no larger than 16 KiB.');const{rows}=await this.pool.query('INSERT INTO identity_audit_events(actor_identity_id,event_type,subject_type,subject_id,request_id,ip_address,user_agent,metadata) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING *',[actorIdentityId,eventType,subjectType,subjectId,requestId,ipAddress,userAgent,JSON.stringify(metadata)]);return auditFromRow(rows[0])}
 async listForSubject(subjectType,subjectId,{limit=50,beforeEventId}={}){if(!Number.isInteger(limit)||limit<1||limit>100)throw new TypeError('Audit page size must be 1 to 100.');const{rows}=await this.pool.query('SELECT * FROM identity_audit_events WHERE subject_type=$1 AND subject_id=$2 AND ($3::bigint IS NULL OR event_id<$3::bigint) ORDER BY event_id DESC LIMIT $4',[subjectType,subjectId,beforeEventId??null,limit]);return rows.map(auditFromRow)}
 async listForActor(actorIdentityId,{limit=50,beforeEventId}={}){if(!Number.isInteger(limit)||limit<1||limit>100)throw new TypeError('Audit page size must be 1 to 100.');const{rows}=await this.pool.query('SELECT * FROM identity_audit_events WHERE actor_identity_id=$1 AND ($2::bigint IS NULL OR event_id<$2::bigint) ORDER BY event_id DESC LIMIT $3',[actorIdentityId,beforeEventId??null,limit]);return rows.map(auditFromRow)}
}

const EXPIRED_STATE_PRUNE_TARGETS = Object.freeze([
  ['identitySessions', 'identity_sessions', 'expires_at <= $1 OR revoked_at IS NOT NULL'],
  ['pendingConsents', 'oauth_pending_consents', 'expires_at <= $1'],
  ['authorizationCodes', 'oauth_authorization_codes', 'expires_at <= $1 OR redeemed_at IS NOT NULL'],
  ['issuedTokens', 'oauth_issued_tokens', 'expires_at <= $1'],
  ['refreshTokens', 'oauth_refresh_tokens', 'expires_at <= $1'],
  ['oauthRevocations', 'oauth_token_revocations', 'expires_at <= $1'],
  ['federationRevocations', 'federation_token_revocations', 'expires_at <= $1'],
  ['accountSecurityRateLimits', 'identity_account_security_rate_limits', 'expires_at <= $1'],
]);

export class PostgresMaintenanceService {
  constructor(pool, { now = () => new Date() } = {}) {
    if (!pool || typeof pool.connect !== 'function') throw new TypeError('A PostgreSQL pool is required.');
    if (typeof now !== 'function') throw new TypeError('Maintenance clock must be a function.');
    this.pool = pool;
    this.now = now;
  }

  async pruneExpiredState({ batchSize = 500 } = {}) {
    if (!Number.isSafeInteger(batchSize) || batchSize < 1 || batchSize > 5_000) {
      throw new TypeError('Maintenance batch size must be between 1 and 5000.');
    }
    const observedNow = this.now();
    const now = observedNow instanceof Date ? observedNow : new Date(observedNow);
    if (!Number.isFinite(now.getTime())) throw new TypeError('Maintenance clock returned an invalid date.');

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1)', [724193082]);
      const deleted = {};
      for (const [name, table, predicate] of EXPIRED_STATE_PRUNE_TARGETS) {
        const sql = `WITH doomed AS (
          SELECT ctid FROM ${table}
          WHERE ${predicate}
          ORDER BY expires_at
          FOR UPDATE SKIP LOCKED
          LIMIT $2
        )
        DELETE FROM ${table} AS target
        USING doomed
        WHERE target.ctid = doomed.ctid`;
        const result = await client.query(sql, [now, batchSize]);
        deleted[name] = result.rowCount ?? 0;
      }
      await client.query('COMMIT');
      return Object.freeze(deleted);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}

export function createPostgresPersistence(pool, {
  masAuthorityId,
  verifyTenantBindingEvidence,
  verifyTenantBindingEvidenceHealthCheck,
  evidenceVerifier,
  authorizeMasSubjectLink,
  authorizeMasSubjectRevoke,
  createMasRegistrationPrincipal,
} = {}) {
  if(!pool||typeof pool.query!=='function')throw new TypeError('A PostgreSQL pool is required.');
  const oauthStateStore=new PostgresOAuthStateStore(pool);
  const identityRepository = new PostgresIdentityRepository(pool);
  const organisationRegistry = new PostgresOrganisationRegistry(pool);
  const serviceIdentityRegistry = new PostgresServiceIdentityRegistry(pool);
  const masTenantOrganisationRegistry = masAuthorityId
    ? new PostgresMasTenantOrganisationRegistry(pool, {
        authorityId: masAuthorityId,
        verifyBindingEvidence: verifyTenantBindingEvidence,
        verifyBindingEvidenceHealthCheck: verifyTenantBindingEvidenceHealthCheck,
      })
    : null;
  const masSubjectAuthorizers = masAuthorityId && evidenceVerifier
    ? createPostgresMasSubjectAuthorizers({
        tenantOrganisationRegistry: masTenantOrganisationRegistry,
        organisationRegistry,
        identityRepository,
        serviceIdentityRegistry,
        evidenceVerifier,
      })
    : null;
  const masSubjectReferenceRegistry = masAuthorityId
    ? new PostgresMasSubjectReferenceRegistry(pool, {
        authorityId: masAuthorityId,
        authorizeLink: authorizeMasSubjectLink ?? masSubjectAuthorizers?.authorizeLink,
        authorizeRevoke: authorizeMasSubjectRevoke ?? masSubjectAuthorizers?.authorizeRevoke,
        verifyTenantBindingEvidence,
        verifyTenantBindingEvidenceHealthCheck,
      })
    : null;
  const masClientResourceRegistry = masAuthorityId
    ? new PostgresMasClientResourceRegistry(pool, { authorityId: masAuthorityId })
    : null;
  const masRequestReplayRegistry = masAuthorityId
    ? new PostgresMasRequestReplayRegistry(pool, { authorityId: masAuthorityId })
    : null;
  const masRegistrationRepository = masAuthorityId && typeof createMasRegistrationPrincipal === 'function'
    ? new PostgresDiiMasRegistrationRepository(pool, {
        authorityId: masAuthorityId,
        createPrincipal: createMasRegistrationPrincipal,
      })
    : null;
  return Object.freeze({
    identityRepository,
    masSubjectReferenceRegistry,
    masTenantOrganisationRegistry,
    masSubjectAuthorizers,
    masClientResourceRegistry,
    masRequestReplayRegistry,
    masRegistrationRepository,
    sessions:new PostgresSessionService(pool),
    applicationRegistry:new PostgresApplicationRegistry(pool),
    organisationRegistry,
    serviceIdentityRegistry,
    federationRegistry:new PostgresFederationRegistry(pool),
    oauthStateStore,
    revocationStore:oauthStateStore,
    signingKeyRepository:new PostgresSigningKeyRepository(pool),
    auditEvents:new PostgresAuditEventRepository(pool),
    maintenance:new PostgresMaintenanceService(pool),
    accountDeletion:new PostgresAccountDeletionService(pool),
  });
}
