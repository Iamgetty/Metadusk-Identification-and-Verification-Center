import { randomBytes, createHash, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import {
  signAsRFC9421ToRequestOrResponse,
  parseRFC9421RequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';

const REQUEST_COMPONENTS = Object.freeze([
  '@method', '@authority', '@path', 'content-type', 'content-digest',
  'x-dii-mas-correlation-id',
]);
const RESPONSE_COMPONENTS = Object.freeze([
  '@status', 'content-type', 'content-digest', 'x-dii-mas-correlation-id',
  ['@method', new Map([['req', true]])],
  ['@authority', new Map([['req', true]])],
  ['@path', new Map([['req', true]])],
  ['content-digest', new Map([['req', true]])],
  ['x-dii-mas-correlation-id', new Map([['req', true]])],
]);
function assert(condition, message) {
  if (!condition) throw new TypeError(message);
}
function makeDigest(body) {
  return 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':';
}
function requireDigest(headers) {
  const value = headers['content-digest'];
  assert(typeof value === 'string' && /^sha-256=:[A-Za-z0-9+/]{43}=:$/.test(value),
    'A single SHA-256 Content-Digest is required.');
}
function makeRequestLike(context, rawBody) {
  return {
    method: context.method,
    url: 'https://' + context.authority + context.requestTarget,
    headers: { ...context.headers },
    rawHeaders: [...context.rawHeaders],
    body: rawBody,
  };
}
function makeSigningKey({ keyId, privateKey, sign }) {
  assert(typeof keyId === 'string' && keyId.length > 0, 'DII service signing key ID is required.');
  assert(!(privateKey && typeof sign === 'function'),
    'Provide either a KMS signer or a local Ed25519 private key, not both.');
  assert((privateKey?.asymmetricKeyType === 'ed25519') || typeof sign === 'function',
    'DII service signing key must be Ed25519 or a KMS-backed Ed25519 signer.');
  return {
    keyId,
    algorithm: { name: 'Ed25519' },
    signatureAlgorithm: 'ed25519',
    signer: async ({ signingString }) => {
      const input = Buffer.from(signingString, 'utf8');
      const signature = privateKey
        ? cryptoSign(null, input, privateKey)
        : await sign(new Uint8Array(input));
      assert(signature instanceof Uint8Array && signature.length === 64,
        'DII service signer must return an exact 64-byte Ed25519 signature.');
      return Buffer.from(signature);
    },
  };
}
function signatureMetadata(parsed, now, freshness) {
  assert(parsed?.version === 'rfc9421' && parsed.value.length === 1,
    'Exactly one RFC 9421 signature is required.');
  const [, item] = parsed.value[0];
  assert(item.algorithm === 'ed25519', 'Only Ed25519 signatures are accepted.');
  assert(typeof item.keyid === 'string' && item.keyid.length > 0, 'Signature key ID is required.');
  assert(Number.isSafeInteger(item.created) && Number.isSafeInteger(item.expires),
    'Signature creation and expiry are required.');
  assert(typeof item.nonce === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(item.nonce),
    'A unique signature nonce is required.');
  const seconds = Math.floor(now() / 1000);
  assert(item.created <= seconds + freshness.maxFutureSkewSeconds, 'Signature is future-dated.');
  assert(item.created >= seconds - freshness.maxAgeSeconds, 'Signature is stale.');
  assert(item.expires >= seconds && item.expires > item.created, 'Signature has expired.');
  assert(item.expires - item.created <= freshness.maxAgeSeconds, 'Signature lifetime exceeds policy.');
  return item;
}

/**
 * Concrete DII side of the MAS service channel.
 * All trust/key/replay authorities are explicit injected ports. It creates no
 * database, cache, Durable Object, queue or other replay-state authority.
 */
export function createDiiMasNodeServiceChannel({
  expectedAuthority,
  resolvePeerCertificate,
  resolveMasPublicKey,
  replayLedger,
  diiSigningKeyProvider,
  authorizeOperation,
  freshness,
  now = Date.now,
}) {
  assert(typeof expectedAuthority === 'string' && expectedAuthority.length > 0 && expectedAuthority.trim() === expectedAuthority, 'The exact DII service authority is required.');
  assert(typeof resolvePeerCertificate === 'function', 'A certificate trust resolver is required.');
  assert(typeof resolveMasPublicKey === 'function', 'A trusted MAS signing-key resolver is required.');
  assert(replayLedger && typeof replayLedger.consume === 'function',
    'A durable replay ledger backed by the approved identity authority is required.');
  assert(typeof diiSigningKeyProvider === 'function', 'An active DII Ed25519 signing-key provider is required.');
  assert(typeof authorizeOperation === 'function', 'A tenant/client operation authorization resolver is required.');
  assert(freshness && Number.isSafeInteger(freshness.maxAgeSeconds) && freshness.maxAgeSeconds > 0 &&
    Number.isSafeInteger(freshness.maxFutureSkewSeconds) && freshness.maxFutureSkewSeconds >= 0,
  'An explicit freshness policy is required.');

  async function authenticateTransport(context) {
    const transport = context?.transport;
    const certificate = transport?.peerCertificate;
    if (transport?.encrypted !== true || transport?.authorized !== true ||
        !certificate?.fingerprint256 || !certificate?.raw) return false;
    const peer = await resolvePeerCertificate({
      fingerprint256: certificate.fingerprint256,
      subjectAltName: certificate.subjectaltname ?? '',
      validFrom: certificate.valid_from,
      validTo: certificate.valid_to,
    });
    return peer?.active === true && peer.serviceIdentity === 'mas';
  }

  async function verifySignedRequest({ requestContext, rawBody }) {
    assert(Buffer.isBuffer(rawBody) && rawBody.length > 0 && rawBody.length <= 16 * 1024,
      'The exact bounded request body is required.');
    assert(requestContext.authority === expectedAuthority, 'The DII request authority is incorrect.');
    assert(await authenticateTransport(requestContext), 'An authorized MAS mTLS peer is required.');
    const request = makeRequestLike(requestContext, rawBody);
    requireDigest(request.headers);
    assert(await verifyRFC9530DigestHeader(request, rawBody, {
      algorithms: ['sha-256'], verifyAll: true, failOnNoDigest: true,
    }) === true, 'Exact request-body digest verification failed.');
    const correlationId = request.headers['x-dii-mas-correlation-id'];
    assert(typeof correlationId === 'string' && /^[A-Za-z0-9_-]{24,128}$/.test(correlationId),
      'A valid correlation identifier is required.');
    const parsed = parseRFC9421RequestOrResponse(request, {
      requiredComponents: { rfc9421: REQUEST_COMPONENTS },
      clockSkew: {
        now: new Date(now()),
        forward: freshness.maxFutureSkewSeconds * 1000,
        delay: freshness.maxAgeSeconds * 1000,
      },
    });
    const meta = signatureMetadata(parsed, now, freshness);
    const trustedKey = await resolveMasPublicKey({ keyId: meta.keyid, algorithm: meta.algorithm });
    assert(trustedKey?.active === true && trustedKey.serviceIdentity === 'mas' &&
      trustedKey.publicKey?.asymmetricKeyType === 'ed25519',
    'The MAS signing key is unknown, inactive or not Ed25519.');
    assert(await verifyRFC9421Signature(parsed.value, {
      algorithms: ['ed25519'],
      verifyAll: true,
      verifier: async ({ signingString, signature }) =>
        cryptoVerify(null, Buffer.from(signingString, 'utf8'), trustedKey.publicKey, signature),
    }) === true, 'MAS HTTP Message Signature verification failed.');
    assert(await replayLedger.consume({
      scope: requestContext.requestTarget === '/v1/mas/subjects/resolve'
        ? 'dii.mas.subject-resolution'
        : requestContext.requestTarget === '/v1/mas/subjects/status'
          ? 'dii.mas.subject-reference-status' : 'dii.mas.registration',
      keyId: meta.keyid,
      nonce: meta.nonce,
      expiresAt: meta.expires,
      correlationId,
    }) === true, 'MAS request replay detected.');
    return Object.freeze({
      serviceIdentity: 'mas',
      async assertOperationAllowed(operation, scope) {
        assert(['dii.identity.register', 'dii.identity.resolve', 'dii.identity.resolve_subject_reference'].includes(operation),
          'MAS is not authorized for this DII operation.');
        assert(scope && typeof scope === 'object' && !Array.isArray(scope),
          'A validated tenant and client scope is required.');
        assert(typeof scope.tenantId === 'string' && scope.tenantId.length > 0 &&
          typeof scope.clientId === 'string' && scope.clientId.length > 0,
        'The tenant and client scope is invalid.');
        if (operation === 'dii.identity.register' || operation === 'dii.identity.resolve') {
          assert(['person', 'organisation', 'service'].includes(scope.principalType),
            'The tenant, client and principal-type scope is invalid.');
        }
        if (operation === 'dii.identity.resolve') {
          assert(typeof scope.principalRef === 'string' && scope.principalRef.length > 0,
            'Subject resolution requires the exact DII principal reference.');
        }
        if (operation === 'dii.identity.resolve_subject_reference') {
          assert(typeof scope.subjectRef === 'string' && scope.subjectRef.length >= 16 && scope.subjectRef.length <= 256,
            'Subject-reference status requires the exact immutable DII subject reference.');
        }
        assert(await authorizeOperation(Object.freeze({ serviceIdentity: 'mas', operation, ...scope })) === true,
          'MAS is not authorized for this tenant, client and principal.');
      },
    });
  }

  async function signResponse({ requestContext, status, body }) {
    assert(Number.isInteger(status) && status >= 200 && status <= 599, 'HTTP response status is invalid.');
    assert(Buffer.isBuffer(body) && body.length > 0 && body.length <= 16 * 1024,
      'Exact response bytes are required.');
    const request = makeRequestLike(requestContext, Buffer.alloc(0));
    const correlationId = request.headers['x-dii-mas-correlation-id'];
    assert(typeof correlationId === 'string' && /^[A-Za-z0-9_-]{24,128}$/.test(correlationId),
      'A valid request correlation identifier is required.');
    const headers = {
      'content-type': 'application/json; charset=utf-8',
      'content-digest': makeDigest(body),
      'x-dii-mas-correlation-id': correlationId,
      'cache-control': 'no-store',
    };
    const keyMaterial = await diiSigningKeyProvider({ audience: requestContext.authority });
    assert(keyMaterial?.active === true, 'The DII response signing key is not active.');
    const signingKey = makeSigningKey(keyMaterial);
    const response = { req: request, statusCode: status, headers, body };
    const created = Math.floor(now() / 1000);
    await signAsRFC9421ToRequestOrResponse(response, {
      dii: {
        key: signingKey,
        identifiers: RESPONSE_COMPONENTS,
        created,
        expiresAfter: freshness.maxAgeSeconds,
        nonce: randomBytes(24).toString('base64url'),
      },
    }, { scheme: 'https', request });
    return Object.freeze({
      'content-type': headers['content-type'],
      'content-digest': headers['content-digest'],
      'x-dii-mas-correlation-id': correlationId,
      'cache-control': 'no-store',
      'signature-input': headers['Signature-Input'] ?? headers['signature-input'],
      signature: headers.Signature ?? headers.signature,
    });
  }

  return Object.freeze({ authenticateTransport, verifySignedRequest, signResponse });
}
