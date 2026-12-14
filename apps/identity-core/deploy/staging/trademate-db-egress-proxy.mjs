import { createHash } from 'node:crypto';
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
        const upstream = await fetchImpl('https://kms.' + region + '.amazonaws.com/', {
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
      const upstream = await fetchImpl('https://sts.' + region + '.amazonaws.com/', {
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
