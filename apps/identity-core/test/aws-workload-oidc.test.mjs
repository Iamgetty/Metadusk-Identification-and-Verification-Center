import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { chmodSync, chownSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createAwsWorkloadOidc } from '../src/aws-workload-oidc.mjs';

const accessKeyPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const accessJwk = {
  ...accessKeyPair.publicKey.export({ format: 'jwk' }),
  kid: 'a'.repeat(64),
  alg: 'RS256',
  use: 'sig',
};
const accessKeyFetcher = async (url, options) => {
  assert.equal(String(url), 'https://lucky-hall-c3f1.cloudflareaccess.com/cdn-cgi/access/certs');
  assert.equal(options.redirect, 'error');
  return new Response(JSON.stringify({ keys: [accessJwk] }), {
    status: 200, headers: { 'content-type': 'application/json' },
  });
};
const accessAssertion = (audience, issuer = 'https://lucky-hall-c3f1.cloudflareaccess.com', exp = 1796400120) => {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: accessJwk.kid })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: issuer, sub: 'synthetic-cloudflare-access-subject', aud: audience, iat: 1796400000, exp })).toString('base64url');
  const input = header + '.' + payload;
  return input + '.' + sign('RSA-SHA256', Buffer.from(input), accessKeyPair.privateKey).toString('base64url');
};

test('AWS workload OIDC publishes ES384 JWKS and issues narrowly scoped short-lived tokens', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-'));
  chmodSync(directory, 0o700);
  const keyPath = join(directory, 'signing-key.pem');
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const issuer = 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc';
    const service = createAwsWorkloadOidc({
      env: {
        IDENTITY_AWS_WORKLOAD_ISSUER: issuer,
        IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
        IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
        IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
      },
      clock: () => 1796400000,
      fetchImpl: accessKeyFetcher,
    });
    assert.equal(await service.healthCheck(), true);
    const metadata = service.metadata();
    assert.equal(metadata.issuer, issuer);
    assert.equal(metadata.jwks_uri, issuer + '/jwks');
    assert.deepEqual(metadata.id_token_signing_alg_values_supported, ['ES384']);
    assert.deepEqual(metadata.claims_supported, ['aud', 'iat', 'iss', 'sub']);
    const jwk = service.jwks().keys[0];
    assert.equal(jwk.alg, 'ES384');
    assert.equal(jwk.crv, 'P-384');

    const token = (await service.issueToken(accessAssertion('a'.repeat(64)))).id_token;
    const [header, payload, signature] = token.split('.');
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url').toString('utf8')), {
      alg: 'ES384', typ: 'JWT', kid: jwk.kid,
    });
    assert.equal(claims.iss, issuer);
    assert.equal(claims.sub, 'metadusk-dii-email-relay');
    assert.equal(claims.aud, 'sts.amazonaws.com');
    assert.equal(claims.exp - claims.iat, 120);
    assert.equal(verify('sha384', Buffer.from(header + '.' + payload), {
      key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
    }, Buffer.from(signature, 'base64url')), true);
    const kmsToken = await service.issueIdentityKmsToken();
    const [kmsHeader, kmsPayload, kmsSignature] = kmsToken.split('.');
    const kmsClaims = JSON.parse(Buffer.from(kmsPayload, 'base64url').toString('utf8'));
    assert.equal(kmsClaims.iss, issuer);
    assert.equal(kmsClaims.sub, 'metadusk-dii-identity');
    assert.equal(kmsClaims.aud, 'sts.amazonaws.com');
    assert.equal(kmsClaims.exp - kmsClaims.iat, 120);
    assert.equal(verify('sha384', Buffer.from(kmsHeader + '.' + kmsPayload), {
      key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
    }, Buffer.from(kmsSignature, 'base64url')), true);
    const relay = await service.signRelayAssertion('email_verification', 'a'.repeat(64));
    const [relayHeader, relayPayload, relaySignature] = relay.split('.');
    const relayClaims = JSON.parse(Buffer.from(relayPayload, 'base64url').toString('utf8'));
    assert.equal(relayClaims.iss, issuer);
    assert.equal(relayClaims.sub, 'metadusk-dii-identity');
    assert.equal(relayClaims.aud, 'metadusk-dii-email-relay');
    assert.equal(relayClaims.purpose, 'email_verification');
    assert.equal(relayClaims.body_sha256, 'a'.repeat(64));
    assert.throws(() => service.signRelayAssertion('email_verification'), /bind the exact request-body/);
    assert.equal(relayClaims.exp - relayClaims.iat, 60);
    assert.equal(verify('sha384', Buffer.from(relayHeader + '.' + relayPayload), {
      key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
    }, Buffer.from(relaySignature, 'base64url')), true);
    await assert.rejects(() => service.issueToken('not-a-jwt'), /authentication failed/);
    await assert.rejects(() => service.issueToken(accessAssertion('wrong-audience')), /authentication failed/);
    const validAssertion = accessAssertion('a'.repeat(64));
    const [validHeader, validPayload, validSignature] = validAssertion.split('.');
    const changedSignature = (validSignature[0] === 'A' ? 'B' : 'A') + validSignature.slice(1);
    await assert.rejects(() => service.issueToken(validHeader + '.' + validPayload + '.' + changedSignature), /authentication failed/);
    await assert.rejects(() => service.issueToken(accessAssertion('a'.repeat(64), 'https://attacker.cloudflareaccess.com')), /authentication failed/);
    await assert.rejects(() => service.issueToken(accessAssertion('a'.repeat(64), undefined, 1796399999)), /authentication failed/);
    const missingSubjectPayload = Buffer.from(JSON.stringify({
      iss: 'https://lucky-hall-c3f1.cloudflareaccess.com', aud: 'a'.repeat(64),
      iat: 1796400000, exp: 1796400120,
    })).toString('base64url');
    const strictHeader = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: accessJwk.kid })).toString('base64url');
    const missingSubjectInput = strictHeader + '.' + missingSubjectPayload;
    const missingSubjectAssertion = missingSubjectInput + '.' + sign('RSA-SHA256', Buffer.from(missingSubjectInput), accessKeyPair.privateKey).toString('base64url');
    await assert.rejects(() => service.issueToken(missingSubjectAssertion), /authentication failed/);
    const missingIssuedAtPayload = Buffer.from(JSON.stringify({
      iss: 'https://lucky-hall-c3f1.cloudflareaccess.com', sub: 'synthetic-cloudflare-access-subject',
      aud: 'a'.repeat(64), exp: 1796400120,
    })).toString('base64url');
    const missingIssuedAtInput = strictHeader + '.' + missingIssuedAtPayload;
    const missingIssuedAtAssertion = missingIssuedAtInput + '.' + sign('RSA-SHA256', Buffer.from(missingIssuedAtInput), accessKeyPair.privateKey).toString('base64url');
    await assert.rejects(() => service.issueToken(missingIssuedAtAssertion), /authentication failed/);

  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('root-only staging installer can read the UID-1000 0400 workload key only with explicit opt-in', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-root-installer-'));
  chmodSync(directory, 0o700);
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const keyPath = join(directory, 'signing-key.pem');
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const env = {
      IDENTITY_AWS_WORKLOAD_ISSUER: 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc',
      IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
      IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
      IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
    };
    const currentUid = process.getuid();
    const serviceUid = currentUid === 0 ? 1000 : currentUid;
    if (currentUid === 0) chownSync(keyPath, serviceUid, 1000);
    assert.throws(() => createAwsWorkloadOidc({ env, uid: 0, serviceUid: serviceUid + 1 }), /owner-only/);
    const service = createAwsWorkloadOidc({
      env, uid: 0, serviceUid, allowRootReadServiceOwnedKey: true,
    });
    const token = await service.issueIdentityKmsToken();
    const [header, payload, signature] = token.split('.');
    const jwk = createPublicKey(pair.privateKey).export({ format: 'jwk' });
    assert.equal(JSON.parse(Buffer.from(header, 'base64url').toString('utf8')).alg, 'ES384');
    assert.equal(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')).sub, 'metadusk-dii-identity');
    assert.equal(verify('sha384', Buffer.from(header + '.' + payload), {
      key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
    }, Buffer.from(signature, 'base64url')), true);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('AWS workload OIDC refuses non-HTTPS issuers and unsafe key files', () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-'));
  chmodSync(directory, 0o700);
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const keyPath = join(directory, 'signing-key.pem');
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const base = {
      IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
      IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
      IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/token',
    };
    assert.throws(() => createAwsWorkloadOidc({
      env: { ...base, IDENTITY_AWS_WORKLOAD_ISSUER: 'http://issuer.example/aws-email-oidc' },
    }), /canonical HTTPS URL/);
    chmodSync(keyPath, 0o644);
    assert.throws(() => createAwsWorkloadOidc({
      env: { ...base, IDENTITY_AWS_WORKLOAD_ISSUER: 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc' },
    }), /owner-only/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});


test('AWS workload OIDC accepts the temporary customer-owned hostname for the shared staging deployment', () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-domain-'));
  chmodSync(directory, 0o700);
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const keyPath = join(directory, 'signing-key.pem');
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const service = createAwsWorkloadOidc({
      env: {
        IDENTITY_AWS_WORKLOAD_ISSUER: 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc',
        IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
        IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
        IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
      },
    });
    assert.equal(service.issuer, 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('AWS workload OIDC fails closed when Cloudflare Access signing keys are unavailable', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-access-keys-'));
  chmodSync(directory, 0o700);
  const keyPath = join(directory, 'signing-key.pem');
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const service = createAwsWorkloadOidc({
      env: {
        IDENTITY_AWS_WORKLOAD_ISSUER: 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc',
        IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
        IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
        IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/token',
      },
      clock: () => 1796400000,
      fetchImpl: async () => { throw new Error('network unavailable'); },
    });
    assert.equal(await service.healthCheck(), false);
    await assert.rejects(
      () => service.issueToken(accessAssertion('a'.repeat(64))),
      error => error?.code === 'ACCESS_KEY_UNAVAILABLE' && error?.status === 503,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});


test('AWS workload OIDC refreshes the Cloudflare Access JWKS when the signing kid rotates', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-rotation-'));
  chmodSync(directory, 0o700);
  const keyPath = join(directory, 'signing-key.pem');
  let now = 1796400000;
  let fetchCount = 0;
  const rotatedPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rotatedJwk = {
    ...rotatedPair.publicKey.export({ format: 'jwk' }),
    kid: 'b'.repeat(64),
    alg: 'RS256',
    use: 'sig',
  };
  let activeKeys = [accessJwk];
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const service = createAwsWorkloadOidc({
      env: {
        IDENTITY_AWS_WORKLOAD_ISSUER: 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc',
        IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
        IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
        IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/token',
      },
      clock: () => now,
      fetchImpl: async () => {
        fetchCount += 1;
        return Response.json({ keys: activeKeys });
      },
    });
    assert.equal(await service.healthCheck(), true);
    activeKeys = [rotatedJwk];
    now += 31;
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: rotatedJwk.kid })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({
      iss: 'https://lucky-hall-c3f1.cloudflareaccess.com',
      sub: 'synthetic-cloudflare-access-subject',
      aud: 'a'.repeat(64),
      iat: now,
      exp: now + 60,
    })).toString('base64url');
    const input = header + '.' + payload;
    const assertion = input + '.' + sign('RSA-SHA256', Buffer.from(input), rotatedPair.privateKey).toString('base64url');
    const token = await service.issueToken(assertion);
    assert.equal(typeof token.id_token, 'string');
    assert.equal(fetchCount, 2);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('AWS workload OIDC uses only the fixed internal egress proxy when configured for Access keys', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-proxy-'));
  chmodSync(directory, 0o700);
  const keyPath = join(directory, 'signing-key.pem');
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    let requested;
    const service = createAwsWorkloadOidc({
      env: {
        IDENTITY_AWS_WORKLOAD_ISSUER: 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc',
        IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
        IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
        IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
        IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL: 'http://dii-email-egress:8080/access/certs',
      },
      fetchImpl: async url => {
        requested = String(url);
        return Response.json({ keys: [accessJwk] });
      },
    });
    assert.equal(await service.healthCheck(), true);
    assert.equal(requested, 'http://dii-email-egress:8080/access/certs');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('AWS workload OIDC publishes previous public keys during signing-key rollover', () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-overlap-'));
  chmodSync(directory, 0o700);
  try {
    const currentPair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const previousPair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const keyPath = join(directory, 'signing-key.pem');
    writeFileSync(keyPath, currentPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const previousJwk = {
      ...previousPair.publicKey.export({ format: 'jwk' }),
      kid: 'aws-email-previous-key',
      alg: 'ES384',
      use: 'sig',
    };
    const service = createAwsWorkloadOidc({
      env: {
        IDENTITY_AWS_WORKLOAD_ISSUER: 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc',
        IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
        IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
        IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
        IDENTITY_AWS_WORKLOAD_PREVIOUS_PUBLIC_KEYS_JSON: JSON.stringify([previousJwk]),
      },
    });
    const keys = service.jwks().keys;
    assert.equal(keys.length, 2);
    assert.notEqual(keys[0].kid, keys[1].kid);
    assert.equal(keys[1].kid, previousJwk.kid);
    assert.equal(keys[1].x, previousJwk.x);
    assert.equal(keys[1].y, previousJwk.y);
    assert.equal('d' in keys[1], false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('AWS workload OIDC rejects private, duplicate, and malformed previous signing keys', () => {
  const directory = mkdtempSync(join(tmpdir(), 'dii-aws-oidc-overlap-invalid-'));
  chmodSync(directory, 0o700);
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const keyPath = join(directory, 'signing-key.pem');
    writeFileSync(keyPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o400 });
    const base = {
      IDENTITY_AWS_WORKLOAD_ISSUER: 'https://dii-aws-oidc.trademate.cfd/aws-email-oidc',
      IDENTITY_AWS_WORKLOAD_SIGNING_PRIVATE_KEY_FILE: keyPath,
      IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
      IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
    };
    const publicJwk = {
      ...pair.publicKey.export({ format: 'jwk' }),
      kid: 'aws-email-duplicate-key',
      alg: 'ES384',
      use: 'sig',
    };
    assert.throws(() => createAwsWorkloadOidc({
      env: { ...base, IDENTITY_AWS_WORKLOAD_PREVIOUS_PUBLIC_KEYS_JSON: '{invalid' },
    }), /Previous AWS workload public keys are invalid/);
    assert.throws(() => createAwsWorkloadOidc({
      env: { ...base, IDENTITY_AWS_WORKLOAD_PREVIOUS_PUBLIC_KEYS_JSON: JSON.stringify([{ ...publicJwk, d: 'private' }]) },
    }), /unique public ES384 JWKs/);
    const service = createAwsWorkloadOidc({ env: base });
    const activeKid = service.jwks().keys[0].kid;
    assert.throws(() => createAwsWorkloadOidc({
      env: { ...base, IDENTITY_AWS_WORKLOAD_PREVIOUS_PUBLIC_KEYS_JSON: JSON.stringify([{ ...publicJwk, kid: activeKid }]) },
    }), /unique public ES384 JWKs/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});


test('AWS workload OIDC supports KMS-backed ES384 signing without a private-key file', async () => {
  const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const publicJwk = pair.publicKey.export({ format: 'jwk' });
  const { createHash } = await import('node:crypto');
  const kid = 'aws-email-' + createHash('sha256')
    .update(Buffer.from(publicJwk.x, 'base64url'))
    .update(Buffer.from(publicJwk.y, 'base64url'))
    .digest('hex').slice(0, 24);
  const workloadKeyId = '00000000-0000-0000-0000-000000000003';
  const issuer = 'https://dii-aws-oidc-prod.trademate.cfd/aws-email-oidc';
  const fetchImpl = async (url, options = {}) => {
    const target = String(url);
    if (target === 'http://dii-db-egress:8443/oidc/health') {
      return new Response(JSON.stringify({ ok: true, key_id: workloadKeyId, kid }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    }
    if (target === 'http://dii-db-egress:8443/oidc/sign') {
      const { signingInput } = JSON.parse(options.body);
      const signature = sign('sha384', Buffer.from(signingInput), {
        key: pair.privateKey, dsaEncoding: 'ieee-p1363',
      }).toString('base64url');
      return new Response(JSON.stringify({ signature }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    }
    return accessKeyFetcher(url, options);
  };
  const service = createAwsWorkloadOidc({
    env: {
      IDENTITY_AWS_WORKLOAD_ISSUER: issuer,
      IDENTITY_AWS_WORKLOAD_TOKEN_ENDPOINT: 'https://dii-aws-oidc-token.trademate.cfd/aws-email-oidc/token',
      IDENTITY_AWS_WORKLOAD_ACCESS_AUD: 'a'.repeat(64),
      IDENTITY_AWS_WORKLOAD_ACCESS_KEYS_URL: 'https://lucky-hall-c3f1.cloudflareaccess.com/cdn-cgi/access/certs',
      IDENTITY_AWS_WORKLOAD_KMS_SIGNER_URL: 'http://dii-db-egress:8443/oidc/sign',
      IDENTITY_AWS_WORKLOAD_KMS_KEY_ID: workloadKeyId,
      IDENTITY_AWS_WORKLOAD_KMS_KID: kid,
      IDENTITY_AWS_WORKLOAD_PUBLIC_JWK_JSON: JSON.stringify({ keys: [{
        kty: 'EC', crv: 'P-384', x: publicJwk.x, y: publicJwk.y,
        use: 'sig', alg: 'ES384', kid,
      }] }),
    },
    clock: () => 1796400000,
    fetchImpl,
  });
  assert.equal(await service.healthCheck(), true);
  assert.equal(service.jwks().keys[0].kid, kid);
  const token = await service.issueIdentityKmsToken();
  const [header, payload, signature] = token.split('.');
  assert.equal(JSON.parse(Buffer.from(header, 'base64url').toString()).kid, kid);
  assert.equal(verify('sha384', Buffer.from(header + '.' + payload), {
    key: createPublicKey({ key: publicJwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
  }, Buffer.from(signature, 'base64url')), true);
});
