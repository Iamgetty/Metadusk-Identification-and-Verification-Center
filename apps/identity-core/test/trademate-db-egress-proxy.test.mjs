import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import net from 'node:net';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createTradeMateDbEgressProxy, TRADEMATE_DB_EGRESS_IDLE_TIMEOUT_MS } from '../deploy/staging/trademate-db-egress-proxy.mjs';

const roleArn = 'arn:aws:iam::661406600284:role/MetaduskDIIProductionKmsSigningRole';
const secretReaderRoleArn = 'arn:aws:iam::661406600284:role/MetaduskDIIProductionTradeMateCustomerSecretReaderRole';
const firstPartyRoleArn = 'arn:aws:iam::661406600284:role/MetaduskDIIProductionFirstPartyKmsSigningRole';
const issuer = 'https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc';
function token(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({
    alg: 'ES384', typ: 'JWT', kid: 'aws-email-' + 'a'.repeat(24),
  })).toString('base64url');
  const claims = {
    iss: issuer, sub: 'metadusk-dii-identity', aud: 'sts.amazonaws.com',
    iat: now, exp: now + 90, jti: 'synthetic-jti-value-1234567890', ...overrides,
  };
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return header + '.' + payload + '.synthetic-signature';
}
async function withProxy(t, fetchImpl, run, envOverrides = {}) {
  const proxy = createTradeMateDbEgressProxy({
    env: {
      AWS_REGION: 'eu-north-1',
      TRADEMATE_RDS_HOST: 'trademate-db.cnoaequa8k6z.eu-north-1.rds.amazonaws.com',
      TRADEMATE_RDS_PORT: '5432',
      TRADEMATE_RDS_PROXY_PORT: '0',
      IDENTITY_KMS_STS_PROXY_PORT: '0',
      DII_EGRESS_BIND_HOST: '127.0.0.1',
      IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN: roleArn,
      TRADEMATE_CUSTOMER_SECRET_READER_ROLE_ARN: secretReaderRoleArn,
      IDENTITY_FIRST_PARTY_KMS_WEB_IDENTITY_ROLE_ARN: firstPartyRoleArn,
      IDENTITY_AWS_WORKLOAD_ISSUER: issuer,
      IDENTITY_KMS_ALLOWED_KEY_IDS: 'synthetic-key-a,synthetic-key-b',
      ...envOverrides,
    },
    fetchImpl,
  });
  await proxy.listen();
  t.after(() => proxy.close());
  const base = 'http://127.0.0.1:' + proxy.stsServer.address().port;
  await run(base);
}

test('DII workload OIDC signer uses the instance profile and dual-stack KMS endpoint', async t => {
  const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const workloadKeyId = '00000000-0000-0000-0000-000000000003';
  const workloadKid = 'aws-email-' + 'a'.repeat(24);
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    const target = String(url);
    calls.push({ target, options });
    if (target === 'http://169.254.169.254/latest/api/token') return new Response('synthetic-imds-token');
    if (target === 'http://169.254.169.254/latest/meta-data/iam/security-credentials/') {
      return new Response('MetaduskDIIProductionRuntimeRole');
    }
    if (target.endsWith('/latest/meta-data/iam/security-credentials/MetaduskDIIProductionRuntimeRole')) {
      return Response.json({
        AccessKeyId: 'SYNTHETIC-NOT-AWS-ACCESS-KEY',
        SecretAccessKey: 'synthetic-secret-key',
        Token: 'synthetic-instance-session-token',
        Expiration: new Date(Date.now() + 3600_000).toISOString(),
      });
    }
    if (target === 'https://kms.eu-north-1.api.aws/') {
      const operation = options.headers['x-amz-target'];
      if (operation === 'TrentService.DescribeKey') {
        return Response.json({ KeyMetadata: {
          KeyState: 'Enabled', KeySpec: 'ECC_NIST_P384', KeyUsage: 'SIGN_VERIFY',
        } });
      }
      if (operation === 'TrentService.GetPublicKey') {
        return Response.json({
          KeySpec: 'ECC_NIST_P384', KeyUsage: 'SIGN_VERIFY',
          SigningAlgorithms: ['ECDSA_SHA_384'],
        });
      }
      if (operation === 'TrentService.Sign') {
        const request = JSON.parse(options.body);
        assert.equal(request.KeyId, workloadKeyId);
        assert.equal(request.MessageType, 'RAW');
        assert.equal(request.SigningAlgorithm, 'ECDSA_SHA_384');
        const signature = sign('sha384', Buffer.from(request.Message, 'base64'), pair.privateKey);
        return Response.json({ Signature: signature.toString('base64') });
      }
    }
    throw new Error('Unexpected proxy upstream: ' + target);
  };
  await withProxy(t, fetchImpl, async base => {
    const health = await fetch(base + '/oidc/health');
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true, key_id: workloadKeyId, kid: workloadKid });
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: 'ES384', typ: 'JWT', kid: workloadKid })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({
      iss: issuer, sub: 'metadusk-dii-identity', aud: 'sts.amazonaws.com',
      iat: now, exp: now + 90, jti: 'synthetic-jti-value-1234567890',
    })).toString('base64url');
    const signingInput = header + '.' + payload;
    const response = await fetch(base + '/oidc/sign', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ signingInput }),
    });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(typeof result.signature, 'string');
    assert.equal(verify('sha384', Buffer.from(signingInput), {
      key: pair.publicKey, dsaEncoding: 'ieee-p1363',
    }, Buffer.from(result.signature, 'base64url')), true);
  }, {
    AWS_EC2_METADATA_DISABLED: 'false',
    AWS_USE_DUALSTACK_ENDPOINT: 'true',
    IDENTITY_AWS_WORKLOAD_KMS_KEY_ID: workloadKeyId,
    IDENTITY_AWS_WORKLOAD_KMS_KID: workloadKid,
  });
  assert.ok(calls.some(call => call.target === 'https://kms.eu-north-1.api.aws/'));
});

test('DII egress proxy forwards only the fixed role web-identity request to regional STS', async t => {
  let call;
  await withProxy(t, async (url, options) => {
    call = { url: String(url), options };
    return new Response('<AssumeRoleWithWebIdentityResponse>ok</AssumeRoleWithWebIdentityResponse>', {
      status: 200, headers: { 'content-type': 'text/xml' },
    });
  }, async base => {
    const body = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity',
      Version: '2011-06-15',
      RoleArn: roleArn,
      RoleSessionName: 'metadusk-dii-kms-signer',
      DurationSeconds: '900',
      WebIdentityToken: token(),
    });
    const response = await fetch(base + '/sts/AssumeRoleWithWebIdentity', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    assert.equal(response.status, 200);
    assert.match(await response.text(), /AssumeRoleWithWebIdentityResponse/);
    assert.equal(call.url, 'https://sts.eu-north-1.amazonaws.com/');
    assert.equal(call.options.redirect, 'error');
    assert.equal(new URLSearchParams(call.options.body).get('RoleArn'), roleArn);
  });
});

test('DII egress proxy allows only the dedicated TradeMate customer secret-reader role in addition to the signing role', async t => {
  let call;
  await withProxy(t, async (url, options) => {
    call = { url: String(url), options };
    return new Response('<AssumeRoleWithWebIdentityResponse>ok</AssumeRoleWithWebIdentityResponse>', {
      status: 200, headers: { 'content-type': 'text/xml' },
    });
  }, async base => {
    const body = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity',
      Version: '2011-06-15',
      RoleArn: secretReaderRoleArn,
      RoleSessionName: 'metadusk-dii-kms-signer',
      DurationSeconds: '900',
      WebIdentityToken: token(),
    });
    const response = await fetch(base + '/sts/AssumeRoleWithWebIdentity', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    assert.equal(response.status, 200);
    assert.equal(new URLSearchParams(call.options.body).get('RoleArn'), secretReaderRoleArn);
    assert.equal(call.url, 'https://sts.eu-north-1.api.aws/');
  }, { AWS_USE_DUALSTACK_ENDPOINT: 'true' });
});

test('DII egress proxy allows the separately scoped first-party KMS signing role', async t => {
  let call;
  await withProxy(t, async (url, options) => {
    call = { url: String(url), options };
    return new Response('<AssumeRoleWithWebIdentityResponse>ok</AssumeRoleWithWebIdentityResponse>', {
      status: 200, headers: { 'content-type': 'text/xml' },
    });
  }, async base => {
    const body = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity',
      Version: '2011-06-15',
      RoleArn: firstPartyRoleArn,
      RoleSessionName: 'metadusk-dii-kms-signer',
      DurationSeconds: '900',
      WebIdentityToken: token(),
    });
    const response = await fetch(base + '/sts/AssumeRoleWithWebIdentity', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    assert.equal(response.status, 200);
    assert.equal(new URLSearchParams(call.options.body).get('RoleArn'), firstPartyRoleArn);
    assert.equal(call.url, 'https://sts.eu-north-1.api.aws/');
  }, { AWS_USE_DUALSTACK_ENDPOINT: 'true' });
});

test('DII egress proxy rejects other subjects, roles, duplicate parameters and open-proxy paths', async t => {
  let calls = 0;
  await withProxy(t, async () => { calls += 1; return new Response('unexpected', { status: 200 }); }, async base => {
    const wrongSubject = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity', Version: '2011-06-15', RoleArn: roleArn,
      RoleSessionName: 'metadusk-dii-kms-signer', DurationSeconds: '900',
      WebIdentityToken: token({ sub: 'metadusk-dii-email-relay' }),
    });
    const deniedSubject = await fetch(base + '/sts/AssumeRoleWithWebIdentity', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: wrongSubject.toString(),
    });
    assert.equal(deniedSubject.status, 403);

    const wrongRole = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity', Version: '2011-06-15', RoleArn: 'arn:aws:iam::661406600284:role/Other',
      RoleSessionName: 'metadusk-dii-kms-signer', DurationSeconds: '900', WebIdentityToken: token(),
    });
    const deniedRole = await fetch(base + '/sts/AssumeRoleWithWebIdentity', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: wrongRole.toString(),
    });
    assert.equal(deniedRole.status, 400);

    const duplicate = wrongRole.toString() + '&Action=AssumeRoleWithWebIdentity';
    const deniedDuplicate = await fetch(base + '/sts/AssumeRoleWithWebIdentity', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: duplicate,
    });
    assert.equal(deniedDuplicate.status, 400);

    const openProxy = await fetch(base + '/fetch?url=https://example.com');
    assert.equal(openProxy.status, 404);
    assert.equal(calls, 0);
  });
});

test('DII egress proxy exposes a minimal liveness endpoint and rejects invalid region configuration', async t => {
  await withProxy(t, async () => new Response('unused'), async base => {
    const response = await fetch(base + '/live');
    assert.equal(response.status, 200);
    assert.equal(await response.text(), 'ok');
  });
  assert.throws(() => createTradeMateDbEgressProxy({
    env: {
      AWS_REGION: 'us-east-1.evil',
      TRADEMATE_RDS_HOST: 'trademate-db.cnoaequa8k6z.eu-north-1.rds.amazonaws.com',
      IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN: roleArn,
      IDENTITY_AWS_WORKLOAD_ISSUER: issuer,
    },
  }), /egress proxy configuration is invalid/);
});

test('DII egress proxy forwards only signed, allowlisted KMS operations to the regional endpoint', async t => {
  let call;
  await withProxy(t, async (url, options) => {
    call = { url: String(url), options };
    return Response.json({ KeyMetadata: { KeyState: 'Enabled' } });
  }, async base => {
    const raw = JSON.stringify({ KeyId: 'synthetic-key-a' });
    const payloadHash = createHash('sha256').update(raw).digest('hex');
    const response = await fetch(base + '/kms', {
      method: 'POST',
      headers: {
        authorization: 'AWS4-HMAC-SHA256 Credential=ASIA1234567890ABCDEF/20261208/eu-north-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature=' + 'a'.repeat(64),
        'content-type': 'application/x-amz-json-1.1',
        'x-amz-date': '20261208T120000Z',
        'x-amz-target': 'TrentService.DescribeKey',
        'x-amz-content-sha256': payloadHash,
        'x-amz-security-token': 'synthetic-session-token',
      },
      body: raw,
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { KeyMetadata: { KeyState: 'Enabled' } });
    assert.equal(call.url, 'https://kms.eu-north-1.amazonaws.com/');
    assert.equal(call.options.headers.authorization.startsWith('AWS4-HMAC-SHA256 Credential=ASIA'), true);
    assert.equal(call.options.headers['x-amz-target'], 'TrentService.DescribeKey');
    assert.equal(Buffer.from(call.options.body).toString(), raw);
  });
});

test('DII egress proxy rejects unapproved KMS operations, keys and altered request bodies', async t => {
  let calls = 0;
  await withProxy(t, async () => { calls += 1; return Response.json({ ok: true }); }, async base => {
    const send = async ({ operation = 'DescribeKey', keyId = 'synthetic-key-a', hashBody = true } = {}) => {
      const raw = JSON.stringify({ KeyId: keyId });
      const payloadHash = hashBody ? createHash('sha256').update(raw).digest('hex') : '0'.repeat(64);
      return fetch(base + '/kms', {
        method: 'POST',
        headers: {
          authorization: 'AWS4-HMAC-SHA256 Credential=ASIA1234567890ABCDEF/20261208/eu-north-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature=' + 'a'.repeat(64),
          'content-type': 'application/x-amz-json-1.1',
          'x-amz-date': '20261208T120000Z',
          'x-amz-target': 'TrentService.' + operation,
          'x-amz-content-sha256': payloadHash,
          'x-amz-security-token': 'synthetic-session-token',
        },
        body: raw,
      });
    };
    assert.equal((await send({ operation: 'CreateKey' })).status, 415);
    assert.equal((await send({ keyId: 'not-allowlisted' })).status, 403);
    assert.equal((await send({ hashBody: false })).status, 403);
    assert.equal(calls, 0);
  });
});

test('TradeMate DB egress idle timeout allows pg pools to retire idle connections first', async () => {
  assert.equal(TRADEMATE_DB_EGRESS_IDLE_TIMEOUT_MS, 120000);
  const upstreamSockets = [];
  const proxy = createTradeMateDbEgressProxy({
    env: {
      AWS_REGION: 'eu-north-1',
      TRADEMATE_RDS_HOST: 'trademate-db.cnoaequa8k6z.eu-north-1.rds.amazonaws.com',
      TRADEMATE_RDS_PORT: '5432',
      TRADEMATE_RDS_PROXY_PORT: '0',
      IDENTITY_KMS_STS_PROXY_PORT: '0',
      DII_EGRESS_BIND_HOST: '127.0.0.1',
      IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN: roleArn,
      IDENTITY_AWS_WORKLOAD_ISSUER: issuer,
      IDENTITY_KMS_ALLOWED_KEY_IDS: 'synthetic-key-a,synthetic-key-b',
    },
    connectImpl: () => {
      const socket = new net.Socket();
      upstreamSockets.push(socket);
      return socket;
    },
  });
  let client;
  await proxy.listen();
  try {
    client = net.createConnection({ host: '127.0.0.1', port: proxy.databaseServer.address().port });
    await new Promise((resolve, reject) => {
      client.once('connect', resolve);
      client.once('error', reject);
    });
    assert.equal(upstreamSockets.length, 1);
    assert.equal(upstreamSockets[0].timeout, TRADEMATE_DB_EGRESS_IDLE_TIMEOUT_MS);
  } finally {
    if (client) {
      const closed = new Promise(resolve => client.once('close', resolve));
      client.destroy();
      await closed;
    }
    for (const socket of upstreamSockets) socket.destroy();
    await Promise.race([
      proxy.close(),
      new Promise((_, reject) => setTimeout(() => reject(new Error('Proxy cleanup timed out.')), 2000)),
    ]);
  }
});


test('first-party DII egress starts without requiring or opening a TradeMate database destination', async t => {
  const { createFirstPartyDiiEgressProxy } = await import('../deploy/staging/trademate-db-egress-proxy.mjs');
  const proxy = createFirstPartyDiiEgressProxy({
    env: {
      AWS_REGION: 'eu-north-1',
      IDENTITY_KMS_WEB_IDENTITY_ROLE_ARN: roleArn,
      IDENTITY_AWS_WORKLOAD_ISSUER: issuer,
      IDENTITY_KMS_ALLOWED_KEY_IDS: 'synthetic-first-party-key',
      IDENTITY_KMS_STS_PROXY_PORT: '0',
      DII_EGRESS_BIND_HOST: '127.0.0.1',
    },
    fetchImpl: async () => new Response('unused'),
  });
  assert.equal(proxy.databaseServer, null);
  await proxy.listen();
  t.after(() => proxy.close());
  const response = await fetch('http://127.0.0.1:' + proxy.stsServer.address().port + '/live');
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'ok');
});
