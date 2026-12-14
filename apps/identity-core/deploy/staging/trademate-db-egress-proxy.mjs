import { createHash, createHmac } from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { URLSearchParams } from 'node:url';

export const TRADEMATE_DB_EGRESS_IDLE_TIMEOUT_MS = 120_000;

const required = (value, name) => {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(name + ' is required.');
  return value.trim();
};

export function createTradeMateDbEgressProxy({ env = process.env, fetchImpl = globalThis.fetch, connectImpl = net.createConnection } = {}) {
  const region = required(env.AWS_REGION, 'AWS_REGION');
  const rdsHost = required(env.TRADEMATE_RDS_HOST, 'TRADEMATE_RDS_HOST');
  const rdsPort = Number(env.TRADEMATE_RDS_PORT || '5432');
  const roleArn = required(env.IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN, 'IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN');
  const issuer = required(env.IDENTITY_AWS_WORKLOAD_ISSUER, 'IDENTITY_AWS_WORKLOAD_ISSUER');
  const databasePort = Number(env.TRADEMATE_RDS_PROXY_PORT || '5432');
  const stsPort = Number(env.IDENTITY_KMS_STS_PROXY_PORT || '8443');
  const bindHost = env.DII_EGRESS_BIND_HOST || '0.0.0.0';
  const dualStack = env.AWS_USE_DUALSTACK_ENDPOINT === 'true';
  const awsSuffix = region.startsWith('cn-') ? 'amazonaws.com.cn' : 'amazonaws.com';
  const kmsHost = dualStack && !region.startsWith('cn-') ? 'kms.' + region + '.api.aws' : 'kms.' + region + '.' + awsSuffix;
  const stsHost = dualStack && !region.startsWith('cn-') ? 'sts.' + region + '.api.aws' : 'sts.' + region + '.' + awsSuffix;
  const secretsManagerHost = dualStack && !region.startsWith('cn-') ? 'secretsmanager.' + region + '.api.aws' : 'secretsmanager.' + region + '.' + awsSuffix;
  const workloadKmsKeyId = env.IDENTITY_AWS_WORKLOAD_KMS_KEY_ID || '';
  const workloadKid = env.IDENTITY_AWS_WORKLOAD_KMS_KID || '';
  const MAX_OIDC_BODY = 12 * 1024;
  let cachedInstanceCredentials = null;
  const MAX_STS_BODY = 16 * 1024;
  const MAX_STS_RESPONSE = 64 * 1024;
  const MAX_KMS_BODY = 16 * 1024;
  const MAX_KMS_RESPONSE = 64 * 1024;
  const allowedKmsKeyIds = new Set((env.IDENTITY_KMS_ALLOWED_KEY_IDS || '').split(',').map(value => value.trim()).filter(Boolean));
  if (allowedKmsKeyIds.size > 12 || [...allowedKmsKeyIds].some(value => value.length > 512)) {
    throw new TypeError('DII KMS key allowlist is invalid.');
  }

  if (!/^[a-z]{2}-[a-z]+-\d$/.test(region) || !/^[A-Za-z0-9.-]{1,253}$/.test(rdsHost) ||
      !rdsHost.endsWith('.rds.amazonaws.com') || !Number.isInteger(rdsPort) || rdsPort !== 5432 ||
      !Number.isInteger(databasePort) || databasePort < 0 || databasePort > 65535 ||
      !Number.isInteger(stsPort) || stsPort < 0 || stsPort > 65535) {
    throw new TypeError('TradeMate database destination is invalid.');
  }
  if (!/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(roleArn)) {
    throw new TypeError('DII KMS role ARN is invalid.');
  }
  const issuerUrl = new URL(issuer);
  if (issuerUrl.protocol !== 'https:' || !issuerUrl.hostname || issuerUrl.username || issuerUrl.password ||
      issuerUrl.pathname !== '/aws-email-oidc' || issuerUrl.search || issuerUrl.hash ||
      issuerUrl.href !== issuerUrl.origin + '/aws-email-oidc') {
    throw new TypeError('DII workload issuer is invalid.');
  }
  async function instanceCredentials() {
    if (env.AWS_EC2_METADATA_DISABLED === 'true') throw new Error('Instance metadata is disabled for the DII OIDC signing proxy.');
    if (cachedInstanceCredentials && cachedInstanceCredentials.expiration - Date.now() > 60_000) return cachedInstanceCredentials;
    const base = 'http://169.254.169.254/latest';
    const tokenResponse = await fetchImpl(base + '/api/token', {
      method: 'PUT',
      headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '21600' },
      signal: AbortSignal.timeout(2000),
      redirect: 'error',
    });
    if (!tokenResponse.ok) throw new Error('DII instance metadata token is unavailable.');
    const token = (await tokenResponse.text()).trim();
    if (!token || token.length > 4096) throw new Error('DII instance metadata token is invalid.');
    const headers = { 'X-aws-ec2-metadata-token': token };
    const roleResponse = await fetchImpl(base + '/meta-data/iam/security-credentials/', {
      headers, signal: AbortSignal.timeout(2000), redirect: 'error',
    });
    if (!roleResponse.ok) throw new Error('DII instance profile role is unavailable.');
    const role = (await roleResponse.text()).trim().split('\n')[0];
    if (!/^[A-Za-z0-9+=,.@_-]{1,256}$/.test(role)) throw new Error('DII instance profile role name is invalid.');
    const credentialsResponse = await fetchImpl(base + '/meta-data/iam/security-credentials/' + encodeURIComponent(role), {
      headers, signal: AbortSignal.timeout(2000), redirect: 'error',
    });
    if (!credentialsResponse.ok) throw new Error('DII instance profile credentials are unavailable.');
    const credentials = await credentialsResponse.json();
    const expiration = Date.parse(credentials?.Expiration);
    if (typeof credentials?.AccessKeyId !== 'string' || typeof credentials?.SecretAccessKey !== 'string' ||
        typeof credentials?.Token !== 'string' || !Number.isFinite(expiration) || expiration <= Date.now() + 30_000) {
      throw new Error('DII instance profile credentials are invalid.');
    }
    cachedInstanceCredentials = {
      accessKeyId: credentials.AccessKeyId,
      secretAccessKey: credentials.SecretAccessKey,
      sessionToken: credentials.Token,
      expiration,
    };
    return cachedInstanceCredentials;
  }

  const sha256 = value => createHash('sha256').update(value).digest('hex');
  const hmac = (key, value, encoding) => createHmac('sha256', key).update(value).digest(encoding);
  async function kmsRequestWithInstanceRole(operation, input) {
    const credentials = await instanceCredentials();
    const host = kmsHost;
    const endpoint = 'https://' + host + '/';
    const body = JSON.stringify(input);
    const payloadHash = sha256(body);
    const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const headers = {
      host,
      'content-type': 'application/x-amz-json-1.1',
      'x-amz-date': amzDate,
      'x-amz-target': 'TrentService.' + operation,
      'x-amz-content-sha256': payloadHash,
      'x-amz-security-token': credentials.sessionToken,
    };
    const signedHeaders = Object.keys(headers).sort().join(';');
    const canonicalHeaders = Object.keys(headers).sort().map(key => key + ':' + String(headers[key]).trim() + '\n').join('');
    const canonicalRequest = 'POST\n/\n\n' + canonicalHeaders + '\n' + signedHeaders + '\n' + payloadHash;
    const scope = dateStamp + '/' + region + '/kms/aws4_request';
    const stringToSign = 'AWS4-HMAC-SHA256\n' + amzDate + '\n' + scope + '\n' + sha256(canonicalRequest);
    const kDate = hmac('AWS4' + credentials.secretAccessKey, dateStamp);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, 'kms');
    const kSigning = hmac(kService, 'aws4_request');
    headers.authorization = 'AWS4-HMAC-SHA256 Credential=' + credentials.accessKeyId + '/' + scope +
      ', SignedHeaders=' + signedHeaders + ', Signature=' + hmac(kSigning, stringToSign, 'hex');
    const response = await fetchImpl(endpoint, {
      method: 'POST', headers, body, signal: AbortSignal.timeout(8000), redirect: 'error',
    });
    const text = await response.text();
    if (!response.ok || text.length > MAX_KMS_RESPONSE) throw new Error('DII workload OIDC KMS operation failed.');
    return text ? JSON.parse(text) : {};
  }

  function derEcdsaToP1363(signature) {
    const der = Buffer.from(signature);
    if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) throw new Error('KMS returned an invalid ECDSA DER signature.');
    let offset = 2;
    if (der[offset++] !== 0x02) throw new Error('KMS returned an invalid ECDSA r integer.');
    const rLength = der[offset++];
    const r = der.subarray(offset, offset + rLength); offset += rLength;
    if (der[offset++] !== 0x02) throw new Error('KMS returned an invalid ECDSA s integer.');
    const sLength = der[offset++];
    const s = der.subarray(offset, offset + sLength); offset += sLength;
    if (offset !== der.length) throw new Error('KMS returned an invalid ECDSA signature length.');
    const normalize = value => {
      let result = value;
      while (result.length > 48 && result[0] === 0) result = result.subarray(1);
      if (result.length > 48) throw new Error('KMS returned an oversized ECDSA integer.');
      return Buffer.concat([Buffer.alloc(48 - result.length), result]);
    };
    return Buffer.concat([normalize(r), normalize(s)]);
  }

  function decodeJwtJson(part) {
    if (typeof part !== 'string' || !/^[A-Za-z0-9_-]+$/.test(part)) return null;
    const decoded = Buffer.from(part, 'base64url');
    if (decoded.toString('base64url') !== part) return null;
    try { return JSON.parse(decoded.toString('utf8')); } catch { return null; }
  }

  function validWorkloadSigningInput(signingInput) {
    if (typeof signingInput !== 'string' || signingInput.length > 8192) return false;
    const parts = signingInput.split('.');
    if (parts.length !== 2) return false;
    const header = decodeJwtJson(parts[0]);
    const claims = decodeJwtJson(parts[1]);
    const now = Math.floor(Date.now() / 1000);
    if (!header || Object.keys(header).some(key => !['alg', 'typ', 'kid'].includes(key)) ||
        header.alg !== 'ES384' || header.typ !== 'JWT' || header.kid !== workloadKid ||
        !claims || typeof claims !== 'object' || Array.isArray(claims) ||
        claims.iss !== issuer || !['metadusk-dii-identity', 'metadusk-dii-email-relay'].includes(claims.sub) ||
        !['sts.amazonaws.com', 'metadusk-dii-email-relay'].includes(claims.aud) ||
        !Number.isSafeInteger(claims.iat) || claims.iat > now + 60 ||
        !Number.isSafeInteger(claims.exp) || claims.exp <= now || claims.exp <= claims.iat ||
        claims.exp - claims.iat > 300 || typeof claims.jti !== 'string' ||
        !/^[A-Za-z0-9_-]{16,128}$/.test(claims.jti)) return false;
    if (claims.aud === 'sts.amazonaws.com') {
      return claims.purpose === undefined && claims.body_sha256 === undefined;
    }
    const sendsEmail = ['email_verification', 'password_reset'].includes(claims.purpose);
    if (!['email_verification', 'password_reset', 'email_provider_check', 'aws_sts_check'].includes(claims.purpose) ||
        claims.sub !== 'metadusk-dii-identity' || claims.exp - claims.iat > 60) return false;
    return sendsEmail
      ? typeof claims.body_sha256 === 'string' && /^[a-f0-9]{64}$/.test(claims.body_sha256)
      : claims.body_sha256 === undefined;
  }

  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');
  if (typeof connectImpl !== 'function') throw new TypeError('A database connection implementation is required.');

  const databaseServer = net.createServer(client => {
    const upstream = connectImpl({ host: rdsHost, port: rdsPort });
    client.setTimeout(TRADEMATE_DB_EGRESS_IDLE_TIMEOUT_MS);
    upstream.setTimeout(TRADEMATE_DB_EGRESS_IDLE_TIMEOUT_MS);
    client.on('timeout', () => client.destroy());
    upstream.on('timeout', () => upstream.destroy());
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
    upstream.on('connect', () => {
      client.pipe(upstream);
      upstream.pipe(client);
    });
    client.on('close', () => upstream.destroy());
    upstream.on('close', () => client.destroy());
  });
  databaseServer.maxConnections = 64;

  const stsServer = http.createServer(async (request, response) => {
    if (request.method === 'GET' && request.url === '/live') {
      response.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' });
      response.end('ok');
      return;
    }
    if (request.method === 'GET' && request.url === '/oidc/health') {
      if (!workloadKmsKeyId || !workloadKid) {
        response.writeHead(404, { 'cache-control': 'no-store' }); response.end(); return;
      }
      try {
        const result = await kmsRequestWithInstanceRole('DescribeKey', { KeyId: workloadKmsKeyId });
        const publicKey = await kmsRequestWithInstanceRole('GetPublicKey', { KeyId: workloadKmsKeyId });
        const metadata = result?.KeyMetadata;
        if (metadata?.KeyState !== 'Enabled' || metadata?.KeySpec !== 'ECC_NIST_P384' ||
            metadata?.KeyUsage !== 'SIGN_VERIFY' || publicKey?.KeySpec !== 'ECC_NIST_P384' ||
            publicKey?.KeyUsage !== 'SIGN_VERIFY' || !publicKey?.SigningAlgorithms?.includes('ECDSA_SHA_384')) {
          response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
          response.end('{"ok":false}'); return;
        }
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify({ ok: true, key_id: workloadKmsKeyId, kid: workloadKid }));
      } catch {
        response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end('{"ok":false}');
      }
      return;
    }
    if (request.method === 'POST' && request.url === '/oidc/sign') {
      if (!workloadKmsKeyId || !workloadKid ||
          !String(request.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
        response.writeHead(404, { 'cache-control': 'no-store' }); response.end(); return;
      }
      const chunks = []; let length = 0;
      try {
        for await (const chunk of request) {
          length += chunk.length;
          if (length > MAX_OIDC_BODY) { response.writeHead(413, { 'cache-control': 'no-store' }); response.end(); return; }
          chunks.push(chunk);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!body || Object.keys(body).length !== 1 || !validWorkloadSigningInput(body.signingInput)) {
          response.writeHead(403, { 'cache-control': 'no-store' }); response.end(); return;
        }
        const signed = await kmsRequestWithInstanceRole('Sign', {
          KeyId: workloadKmsKeyId,
          Message: Buffer.from(body.signingInput, 'utf8').toString('base64'),
          MessageType: 'RAW',
          SigningAlgorithm: 'ECDSA_SHA_384',
        });
        const signature = derEcdsaToP1363(Buffer.from(signed.Signature || '', 'base64'));
        if (signature.length !== 96) throw new Error('KMS returned an invalid ES384 signature.');
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify({ signature: signature.toString('base64url') }));
        signature.fill(0);
      } catch {
        if (!response.headersSent) response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end('{"error":"workload_signing_unavailable"}');
      }
      return;
    }
    if (request.method === 'POST' && request.url === '/secretsmanager') {
      const authorization = String(request.headers.authorization || '');
      const signedHeadersExpected = 'content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target';
      const authMatch = authorization.match(/^AWS4-HMAC-SHA256 Credential=([A-Z0-9]+)\\/(\\d{8})\\/([a-z0-9-]+)\\/secretsmanager\\/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([a-f0-9]{64})$/);
      const amzDate = String(request.headers['x-amz-date'] || '');
      const dateMatch = amzDate.match(/^(\\d{4})(\\d{2})(\\d{2})T(\\d{2})(\\d{2})(\\d{2})Z$/);
      const target = String(request.headers['x-amz-target'] || '');
      const contentType = String(request.headers['content-type'] || '').toLowerCase();
      const securityToken = String(request.headers['x-amz-security-token'] || '');
      if (!authMatch || authMatch[3] !== region || authMatch[4] !== signedHeadersExpected ||
          !dateMatch || authMatch[2] !== amzDate.slice(0, 8) || target !== 'secretsmanager.GetSecretValue' ||
          !contentType.startsWith('application/x-amz-json-1.1') || securityToken.length < 10 || securityToken.length > 8192) {
        response.writeHead(403, { 'cache-control': 'no-store' }); response.end(); return;
      }
      const requestTime = Date.UTC(Number(dateMatch[1]), Number(dateMatch[2]) - 1, Number(dateMatch[3]),
        Number(dateMatch[4]), Number(dateMatch[5]), Number(dateMatch[6]));
      if (!Number.isFinite(requestTime) || Math.abs(Date.now() - requestTime) > 300_000) {
        response.writeHead(403, { 'cache-control': 'no-store' }); response.end(); return;
      }
      const chunks = []; let length = 0;
      try {
        for await (const chunk of request) {
          length += chunk.length;
          if (length > 16 * 1024) { response.writeHead(413, { 'cache-control': 'no-store' }); response.end(); return; }
          chunks.push(chunk);
        }
        const raw = Buffer.concat(chunks).toString('utf8');
        const body = JSON.parse(raw);
        if (!body || Object.keys(body).length !== 1 || body.SecretId !== 'trademate/staging/dii-identity') {
          response.writeHead(403, { 'cache-control': 'no-store' }); response.end(); return;
        }
        const payloadHash = sha256(raw);
        if (String(request.headers['x-amz-content-sha256'] || '') !== payloadHash) {
          response.writeHead(403, { 'cache-control': 'no-store' }); response.end(); return;
        }
        const upstream = await fetchImpl('https://' + secretsManagerHost + '/', {
          method: 'POST',
          headers: {
            authorization: authorization,
            'content-type': request.headers['content-type'],
            'x-amz-date': amzDate,
            'x-amz-target': target,
            'x-amz-content-sha256': payloadHash,
            'x-amz-security-token': securityToken,
          },
          body: raw,
          signal: AbortSignal.timeout(8000),
          redirect: 'error',
        });
        const upstreamBody = await upstream.text();
        if (upstreamBody.length > 64 * 1024) throw new Error('Secrets Manager response is too large.');
        response.writeHead(upstream.status, {
          'content-type': upstream.headers.get('content-type') || 'application/x-amz-json-1.1',
          'cache-control': 'no-store',
        });
        response.end(upstreamBody);
      } catch {
        if (!response.headersSent) response.writeHead(502, { 'cache-control': 'no-store' });
        response.end();
      }
      return;
    }
    if (request.method === 'POST' && request.url === '/kms') {
      const contentType = String(request.headers['content-type'] || '').toLowerCase();
      const target = String(request.headers['x-amz-target'] || '');
      const operation = target.startsWith('TrentService.') ? target.slice('TrentService.'.length) : '';
      const allowedOperations = new Set(['DescribeKey', 'GetPublicKey', 'ListResourceTags', 'Sign']);
      if (!contentType.startsWith('application/x-amz-json-1.1') || !allowedOperations.has(operation)) {
        response.writeHead(415, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      const authorization = String(request.headers.authorization || '');
      const amzDate = String(request.headers['x-amz-date'] || '');
      const payloadHash = String(request.headers['x-amz-content-sha256'] || '');
      const sessionToken = String(request.headers['x-amz-security-token'] || '');
      const authMatch = /^AWS4-HMAC-SHA256 Credential=ASIA[A-Z0-9]{16}\/(\d{8})\/([a-z]{2}-[a-z]+-\d)\/kms\/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature=[a-f0-9]{64}$/.exec(authorization);
      if (!authMatch || authMatch[2] !== region || !/^\d{8}T\d{6}Z$/.test(amzDate) ||
          authMatch[1] !== amzDate.slice(0, 8) || !/^([a-f0-9]{64})$/.test(payloadHash) ||
          !sessionToken || sessionToken.length > 4096 || authorization.length > 4096) {
        response.writeHead(403, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      const chunks = [];
      let length = 0;
      try {
        for await (const chunk of request) {
          length += chunk.length;
          if (length > MAX_KMS_BODY) {
            response.writeHead(413, { 'cache-control': 'no-store' });
            response.end();
            return;
          }
          chunks.push(chunk);
        }
        const raw = Buffer.concat(chunks);
        if (createHash('sha256').update(raw).digest('hex') !== payloadHash) {
          response.writeHead(403, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        let input;
        try { input = JSON.parse(raw.toString('utf8')); }
        catch {
          response.writeHead(400, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        const fields = Object.keys(input || {}).sort();
        const expectedFields = operation === 'Sign'
          ? ['KeyId', 'Message', 'MessageType', 'SigningAlgorithm']
          : ['KeyId'];
        if (!input || fields.join(',') !== expectedFields.sort().join(',') ||
            typeof input.KeyId !== 'string' || !allowedKmsKeyIds.has(input.KeyId)) {
          response.writeHead(403, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        if (operation === 'Sign' &&
            (input.MessageType !== 'RAW' || input.SigningAlgorithm !== 'ED25519_SHA_512' ||
             typeof input.Message !== 'string' || input.Message.length > 8192 ||
             !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(input.Message))) {
          response.writeHead(400, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        const upstream = await fetchImpl('https://' + kmsHost + '/', {
          method: 'POST',
          headers: {
            authorization,
            'content-type': 'application/x-amz-json-1.1',
            'x-amz-date': amzDate,
            'x-amz-target': target,
            'x-amz-content-sha256': payloadHash,
            'x-amz-security-token': sessionToken,
          },
          body: raw,
          signal: AbortSignal.timeout(8000),
          redirect: 'error',
        });
        const body = await upstream.text();
        if (body.length > MAX_KMS_RESPONSE) {
          response.writeHead(502, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        response.writeHead(upstream.status, {
          'content-type': upstream.headers.get('content-type') || 'application/x-amz-json-1.1',
          'cache-control': 'no-store',
        });
        response.end(body);
      } catch {
        if (!response.headersSent) response.writeHead(502, { 'cache-control': 'no-store' });
        response.end();
      }
      return;
    }
    if (request.method !== 'POST' || request.url !== '/sts/AssumeRoleWithWebIdentity') {
      response.writeHead(404, { 'cache-control': 'no-store' });
      response.end();
      return;
    }
    if (!String(request.headers['content-type'] || '').toLowerCase().startsWith('application/x-www-form-urlencoded')) {
      response.writeHead(415, { 'cache-control': 'no-store' });
      response.end();
      return;
    }
    const chunks = [];
    let length = 0;
    try {
      for await (const chunk of request) {
        length += chunk.length;
        if (length > MAX_STS_BODY) {
          response.writeHead(413, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        chunks.push(chunk);
      }
      const raw = Buffer.concat(chunks).toString('utf8');
      const form = new URLSearchParams(raw);
      const allowed = new Set(['Action', 'Version', 'RoleArn', 'RoleSessionName', 'DurationSeconds', 'WebIdentityToken']);
      const seen = new Set();
      for (const key of form.keys()) {
        if (!allowed.has(key) || seen.has(key)) {
          response.writeHead(400, { 'cache-control': 'no-store' });
          response.end();
          return;
        }
        seen.add(key);
      }
      if (seen.size !== allowed.size) {
        response.writeHead(400, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      const token = form.get('WebIdentityToken') || '';
      const parts = token.split('.');
      if (form.get('Action') !== 'AssumeRoleWithWebIdentity' ||
          form.get('Version') !== '2011-06-15' ||
          form.get('RoleArn') !== roleArn ||
          form.get('RoleSessionName') !== 'metadusk-dii-kms-signer' ||
          form.get('DurationSeconds') !== '900' ||
          parts.length !== 3 || token.length > 8192) {
        response.writeHead(400, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      let header;
      let claims;
      try {
        header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      } catch {
        response.writeHead(400, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      const now = Math.floor(Date.now() / 1000);
      if (header.alg !== 'ES384' || header.typ !== 'JWT' || typeof header.kid !== 'string' ||
          !/^aws-email-[a-f0-9]{24}$/.test(header.kid) ||
          claims.iss !== issuer || claims.sub !== 'metadusk-dii-identity' ||
          claims.aud !== 'sts.amazonaws.com' || !Number.isSafeInteger(claims.iat) || claims.iat > now + 60 ||
          !Number.isSafeInteger(claims.exp) || claims.exp <= now || claims.exp <= claims.iat ||
          claims.exp - claims.iat > 120 || typeof claims.jti !== 'string' || claims.jti.length < 16 || claims.jti.length > 128) {
        response.writeHead(403, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      const upstream = await fetchImpl('https://' + stsHost + '/', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: raw,
        signal: AbortSignal.timeout(8000),
        redirect: 'error',
      });
      const body = await upstream.text();
      if (body.length > MAX_STS_RESPONSE) {
        response.writeHead(502, { 'cache-control': 'no-store' });
        response.end();
        return;
      }
      response.writeHead(upstream.status, {
        'content-type': upstream.headers.get('content-type') || 'text/xml',
        'cache-control': 'no-store',
      });
      response.end(body);
    } catch {
      if (!response.headersSent) response.writeHead(502, { 'cache-control': 'no-store' });
      response.end();
    }
  });
  stsServer.requestTimeout = 10000;
  stsServer.headersTimeout = 5000;
  return Object.freeze({
    databaseServer,
    stsServer,
    listen() {
      return Promise.all([
        new Promise((resolve, reject) => {
          databaseServer.once('error', reject);
          databaseServer.listen(databasePort, bindHost, resolve);
        }),
        new Promise((resolve, reject) => {
          stsServer.once('error', reject);
          stsServer.listen(stsPort, bindHost, resolve);
        }),
      ]);
    },
    close() {
      return Promise.all([
        new Promise(resolve => databaseServer.close(() => resolve())),
        new Promise(resolve => stsServer.close(() => resolve())),
      ]);
    },
  });
}

if (process.argv[1] && import.meta.url === new URL('file://' + process.argv[1]).href) {
  const proxy = createTradeMateDbEgressProxy();
  proxy.listen().then(() => process.stdout.write('DII TradeMate egress proxy ready\n'));
  const shutdown = () => { proxy.close().finally(() => process.exit(0)); };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
