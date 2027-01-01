import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { webcrypto } from 'node:crypto';
import {
  parseRFC9421RequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';
import { createDiiMasLifecycleHttpProvider } from '../src/dii-mas-lifecycle-http-provider.mjs';

const authority = 'metadusk-mas-api-edge.metadusk.workers.dev';
const endpoint = 'https://' + authority + '/v1/internal/dii/identity-lifecycle';
const keyId = 'test-dii-lifecycle-key-v1';
const fingerprint = 'A'.repeat(64);
const keyPair = await webcrypto.subtle.generateKey(
  { name: 'Ed25519' }, true, ['sign', 'verify'],
);
const event = Object.freeze({
  eventId: 'dii_evt_0123456789abcdef01234567',
  tenantId: 'tenant-a',
  identityId: 'dii_prn_abcdefghijklmnop',
  principalRef: 'dii_prn_abcdefghijklmnop',
  clientId: 'mas-client-a',
  principalType: 'person',
  subjectRef: 'dii_sub_abcdefghijklmnop',
  eventType: 'identity.status.changed',
  status: 'suspended',
  statusVersion: 4,
  reasonCode: 'risk.review',
  createdAt: 1800000000,
});

class FakeRequest extends EventEmitter {
  constructor(callback, responseBody, responseStatus = 200) {
    super();
    this.callback = callback;
    this.responseBody = responseBody;
    this.responseStatus = responseStatus;
    this.body = null;
  }
  setTimeout() {}
  destroy(error) { this.emit('error', error); }
  end(body) {
    this.body = Buffer.from(body);
    queueMicrotask(() => {
      const response = new EventEmitter();
      response.statusCode = this.responseStatus;
      response.headers = { 'content-type': 'application/json; charset=utf-8' };
      this.callback(response);
      response.emit('data', Buffer.from(this.responseBody));
      response.emit('end');
    });
  }
}

function harness({ acknowledgement, certificateFingerprint = fingerprint } = {}) {
  const { publicKey, privateKey } = keyPair;
  const requests = [];
  const signingKeyProvider = async () => ({
    active: true,
    keyId,
    async sign(bytes) {
      return Buffer.from(await webcrypto.subtle.sign('Ed25519', privateKey, bytes));
    },
    async healthCheck() { return true; },
  });
  const requestImpl = (url, options, callback) => {
    const request = new FakeRequest(
      callback,
      JSON.stringify(acknowledgement ?? {
        acknowledged: true,
        eventId: event.eventId,
        outcome: 'applied',
        revokedSessions: 1,
      }),
    );
    requests.push({ url: url.href, options, request });
    return request;
  };
  const provider = createDiiMasLifecycleHttpProvider({
    endpoint,
    expectedAuthority: authority,
    expectedKeyId: keyId,
    expectedClientFingerprintSha256: fingerprint,
    tlsOptions: { cert: 'test-client-certificate', key: 'test-client-private-key' },
    signingKeyProvider,
    requestImpl,
    clock: () => 1800000000000,
    validateClientCertificate: () => ({
      fingerprint256: certificateFingerprint.match(/.{2}/g).join(':'),
      validTo: 'Jan 01 2030 00:00:00 GMT',
    }),
  });
  return { provider, requests, publicKey };
}

test('sends exact DII lifecycle bytes over pinned mTLS with RFC 9421 Ed25519 and RFC 9530 digest', async () => {
  const h = harness();
  const acknowledgement = await h.provider.applyIdentityLifecycleEvent(event);
  assert.equal(acknowledgement.acknowledged, true);
  assert.equal(acknowledgement.eventId, event.eventId);
  assert.equal(acknowledgement.outcome, 'applied');
  assert.equal(h.requests.length, 1);
  const sent = h.requests[0];
  assert.equal(sent.url, endpoint);
  assert.equal(sent.options.method, 'POST');
  assert.equal(sent.options.rejectUnauthorized, true);
  assert.equal(sent.options.minVersion, 'TLSv1.2');
  assert.equal(sent.options.servername, authority);
  assert.equal(sent.options.cert, 'test-client-certificate');
  assert.equal(sent.options.key, 'test-client-private-key');
  const expectedBody = Buffer.from(JSON.stringify(event));
  assert.deepEqual(sent.request.body, expectedBody);

  const headers = Object.fromEntries(
    Object.entries(sent.options.headers).map(([name, value]) => [name.toLowerCase(), value]),
  );
  const message = {
    method: 'POST',
    url: endpoint,
    headers,
    rawHeaders: Object.entries(headers).flatMap(([name, value]) => [name, value]),
  };
  const parsed = parseRFC9421RequestOrResponse(message, {
    requiredComponents: { rfc9421: [
      '@method', '@authority', '@path', 'content-type', 'content-digest', 'x-mas-dii-correlation-id',
    ] },
    clockSkew: { now: new Date(1800000000000), forward: 5000, delay: 60000 },
  });
  assert.equal(parsed.version, 'rfc9421');
  assert.equal(parsed.value.length, 1);
  const [, metadata] = parsed.value[0];
  assert.equal(metadata.keyid, keyId);
  assert.equal(metadata.algorithm, 'ed25519');
  assert.equal(metadata.nonce, headers['x-mas-dii-correlation-id']);
  assert.match(metadata.nonce, /^[A-Za-z0-9_-]{32,128}$/);
  assert.equal(await verifyRFC9530DigestHeader(message, expectedBody, {
    algorithms: ['sha-256'], verifyAll: true, failOnNoDigest: true,
  }), true);
  assert.equal(await verifyRFC9421Signature(parsed.value, {
    algorithms: ['ed25519'],
    verifyAll: true,
    resolveKey: async () => h.publicKey,
    verifier: async ({ key, signature, signingString }) =>
      webcrypto.subtle.verify('Ed25519', key, signature, new TextEncoder().encode(signingString)),
  }), true);
});

test('does not accept a client certificate fingerprint that differs from the configured pin', () => {
  assert.throws(() => harness({ certificateFingerprint: 'B'.repeat(64) }), /fingerprint/);
});

test('rejects an acknowledgement for another event or an unsupported outcome', async () => {
  const wrongEvent = harness({
    acknowledgement: { acknowledged: true, eventId: 'dii_evt_999999999999999999999999', outcome: 'applied' },
  });
  await assert.rejects(wrongEvent.provider.applyIdentityLifecycleEvent(event), /does not match/);
  const invalidOutcome = harness({
    acknowledgement: { acknowledged: true, eventId: event.eventId, outcome: 'pending' },
  });
  await assert.rejects(invalidOutcome.provider.applyIdentityLifecycleEvent(event), /does not match/);
});

test('health check requires a currently valid client certificate and active request signing key', async () => {
  const h = harness();
  assert.equal(await h.provider.healthCheck(), true);
});
