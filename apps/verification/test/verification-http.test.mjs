import test from 'node:test';
import assert from 'node:assert/strict';
import { createVerificationServer } from '../dist/server.js';
import { createSyntheticJpeg } from './synthetic-jpeg.mjs';
import { OidcTokenValidationError } from '../dist/oidc-token-validation.js';
import { ProviderEvidenceValidationError } from '../dist/provider-adapter.js';
import { StatelessTenantConcurrencyLimiter } from '../dist/stateless-concurrency-limiter.js';

process.env.NODE_ENV = 'test';

process.env.NODE_ENV = 'test';

const now = new Date('2026-11-29T10:00:00.000Z');
const validJpeg = createSyntheticJpeg().toString('base64');
const approvals = { legal: true, providerContract: true, security: true, operations: true, privacyAndTransfer: true };
const registry = {
  version: 'test-v1',
  entries: [{
    countryCode: 'NG', productId: 'kyc', status: 'live',
    supportedSubjectTypes: ['person'], assuranceLevels: ['standard'],
    approvedAdapterKeys: ['approved-ng-kyc'], policyVersion: 'ng-kyc-v1',
    effectiveFrom: '2026-01-01T00:00:00.000Z', reviewedAt: '2026-11-01T00:00:00.000Z',
    approvals,
  }],
};
const evidenceRequest = {
  kind: 'government_id',
  countryCode: 'NG',
  subject: { reference: 'integrator-private-reference', type: 'individual' },
  consent: { captured: true, capturedAt: '2026-11-29T09:59:00.000Z', noticeVersion: 'notice-v1' },
  evidence: [{ type: 'government_id_front', mediaType: 'image/jpeg', data: validJpeg }],
};
const identity = {
  issuer: 'https://issuer.example.test/', subject: 'integrator-backend',
  audience: 'metadusk-identity-api', issuedAt: 1_800_000_000, expiresAt: 1_800_000_300,
  tenantId: 'tenant-acme', productIds: ['kyc'], scopes: ['verification:create'],
};
const adapter = {
  adapterKey: 'approved-ng-kyc', countryCodes: ['NG'], productIds: ['kyc'],
  assuranceLevels: ['standard'], status: 'enabled',
  key: 'approved-ng-kyc',
  capabilities: { countryCodes: ['NG'], verificationKinds: ['government_id'] },
  async validateEvidence() {},
  async verify(request) {
    assert.equal(request.evidence[0].data, validJpeg);
    return {
      check: 'government_id', outcome: 'verified', reasonCodes: ['DOCUMENT_VALID'],
      checkedAt: '2026-11-29T10:00:01.000Z', source: { provider: 'approved-ng-kyc' },
    };
  },
};

async function withServer(runtime, fn) {
  const server = createVerificationServer(runtime);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Test server did not bind a TCP port.');
  try { await fn(`http://127.0.0.1:${address.port}`); }
  finally { await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); }
}

function runtime(overrides = {}) {
  return {
    oidcValidator: { validate: async () => identity },
    coverageRegistry: registry,
    providerAdapters: [adapter],
    ...overrides,
  };
}

test('verification endpoint accepts POST only', async () => {
  await withServer(undefined, async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`);
    assert.equal(response.status, 405);
    assert.equal(response.headers.get('allow'), 'POST');
  });
});

test('verification endpoint is unavailable unless a stateless runtime is explicitly configured', async () => {
  await withServer(undefined, async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, { method: 'POST' });
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('cache-control'), 'no-store');
  });
});

test('rejects invalid bearer tokens before reading or processing evidence', async () => {
  await withServer(runtime({ oidcValidator: { validate: async () => { throw new OidcTokenValidationError(); } } }), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST', headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    assert.equal(response.status, 401);
    assert.equal(response.headers.get('www-authenticate'), 'Bearer realm="metadusk-identity"');
    assert.equal((await response.json()).error.code, 'unauthorized');
  });
});

test('rejects a signed identity without the requested product grant', async () => {
  await withServer(runtime({ oidcValidator: { validate: async () => ({ ...identity, productIds: ['kyb'] }) } }), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST', headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    assert.equal(response.status, 403);
  });
});

test('executes an authorized request and returns no submitted identity evidence', async () => {
  await withServer(runtime(), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST', headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const payload = await response.json();
    assert.equal(payload.verification.outcome, 'verified');
    assert.equal(JSON.stringify(payload).includes('integrator-private-reference'), false);
    assert.equal(JSON.stringify(payload).includes(validJpeg), false);
  });
});

test('returns a safe validation error for malformed verification evidence', async () => {
  await withServer(runtime(), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST', headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify({ ...evidenceRequest, evidence: [] }),
    });
    assert.equal(response.status, 400);
    const body = await response.json();
    assert.equal(body.error.code, 'invalid_verification_request');
    assert.equal(body.error.message, 'The verification request is invalid.');
  });
});


test('clears provider-retained identity references after a successful HTTP verification', async () => {
  let retained;
  const capturingAdapter = {
    ...adapter,
    async verify(request) {
      retained = request;
      return {
        check: 'government_id', outcome: 'verified', reasonCodes: ['DOCUMENT_VALID'],
        checkedAt: '2026-11-29T10:00:01.000Z', source: { provider: 'approved-ng-kyc' },
      };
    },
  };
  await withServer(runtime({ providerAdapters: [capturingAdapter] }), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    assert.equal(response.status, 200);
    assert.equal(retained.subject.reference, '');
    assert.equal(retained.evidence[0].data, '');
  });
});

test('clears provider-retained identity references after a failed HTTP verification', async () => {
  let retained;
  const capturingAdapter = {
    ...adapter,
    async verify(request) {
      retained = request;
      throw new Error('provider failure containing sensitive details');
    },
  };
  await withServer(runtime({ providerAdapters: [capturingAdapter] }), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    assert.equal(response.status, 502);
    assert.equal(retained.subject.reference, '');
    assert.equal(retained.evidence[0].data, '');
    const payload = await response.text();
    assert.equal(payload.includes('sensitive details'), false);
  });
});


test('maps adapter evidence rejection to a safe 400 without calling provider verification', async () => {
  let verifyCalled = false;
  const rejectingAdapter = {
    ...adapter,
    async validateEvidence() { throw new ProviderEvidenceValidationError(); },
    async verify() { verifyCalled = true; throw new Error('must not execute'); },
  };
  await withServer(runtime({ providerAdapters: [rejectingAdapter] }), async (base) => {
    const response = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    assert.equal(response.status, 400);
    const body = await response.json();
    assert.equal(body.error.code, 'invalid_evidence');
    assert.equal(body.error.message, 'The submitted evidence is invalid or unsupported.');
    assert.equal(verifyCalled, false);
  });
});


test('binds provider context only to the authenticated tenant claim and rejects caller tenant overrides', async () => {
  const tokenA = 'a'.repeat(40);
  const tokenB = 'b'.repeat(40);
  const observedTenants = [];
  const capturingAdapter = {
    ...adapter,
    async verify(_request, context) {
      observedTenants.push(context.tenantId);
      return {
        check: 'government_id', outcome: 'verified', reasonCodes: ['DOCUMENT_VALID'],
        checkedAt: '2026-11-29T10:00:01.000Z', source: { provider: 'approved-ng-kyc' },
      };
    },
  };
  const tenantA = { ...identity, tenantId: 'tenant-alpha' };
  const tenantB = { ...identity, tenantId: 'tenant-beta' };
  await withServer(runtime({
    providerAdapters: [capturingAdapter],
    oidcValidator: { validate: async (token) => token === tokenA ? tenantA : tenantB },
  }), async (base) => {
    const forged = await fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify({ ...evidenceRequest, tenantId: 'tenant-beta' }),
    });
    assert.equal(forged.status, 400);
    assert.equal(observedTenants.length, 0);

    for (const token of [tokenA, tokenB]) {
      const response = await fetch(`${base}/v1/products/kyc/verifications`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify(evidenceRequest),
      });
      assert.equal(response.status, 200);
    }
    assert.deepEqual(observedTenants, ['tenant-alpha', 'tenant-beta']);
  });
});



test('rejects excess in-flight work per authenticated tenant and releases the slot', async () => {
  let enteredResolve;
  let finishResolve;
  const entered = new Promise((resolve) => { enteredResolve = resolve; });
  const blocked = new Promise((resolve) => { finishResolve = resolve; });
  const slowAdapter = {
    ...adapter,
    async verify() {
      enteredResolve();
      await blocked;
      return {
        check: 'government_id', outcome: 'verified', reasonCodes: ['DOCUMENT_VALID'],
        checkedAt: '2026-11-29T10:00:01.000Z', source: { provider: 'approved-ng-kyc' },
      };
    },
  };
  await withServer(runtime({
    providerAdapters: [slowAdapter],
    concurrencyLimiter: new StatelessTenantConcurrencyLimiter({ maxConcurrent: 2, maxConcurrentPerTenant: 1 }),
  }), async (base) => {
    const first = fetch(`${base}/v1/products/kyc/verifications`, {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify(evidenceRequest),
    });
    try {
      // Fail promptly if request validation returns before provider execution.
      // A bare wait here can strand the test server when an earlier stage fails.
      const firstOutcome = await Promise.race([
        entered.then(() => ({ entered: true })),
        first.then(async (response) => ({
          entered: false,
          status: response.status,
          body: await response.text(),
        })),
      ]);
      assert.equal(
        firstOutcome.entered,
        true,
        firstOutcome.entered ? undefined : `First request returned HTTP ${firstOutcome.status} before provider execution: ${firstOutcome.body}`,
      );
      const second = await fetch(`${base}/v1/products/kyc/verifications`, {
        method: 'POST',
        headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
        body: JSON.stringify(evidenceRequest),
      });
      assert.equal(second.status, 429);
      assert.equal(second.headers.get('retry-after'), '1');
      assert.equal((await second.json()).error.code, 'concurrency_limit_exceeded');
      finishResolve();
      assert.equal((await first).status, 200);
      const third = await fetch(`${base}/v1/products/kyc/verifications`, {
        method: 'POST',
        headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
        body: JSON.stringify(evidenceRequest),
      });
      assert.equal(third.status, 200);
    } finally {
      // Ensure a failed assertion cannot leave the provider promise/server open.
      finishResolve();
    }
  });
});

test('production verification remains disabled under no-persistence policy even if a shared control is injected', async () => {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  let providerCalled = false;
  try {
    await withServer(runtime({
      distributedAbuseControl: {
        async consumeRequest() { return { allowed: true, retryAfterSeconds: 0 }; },
        async acquireExecution() { return { async release() {} }; },
      },
      providerAdapters: [{ ...adapter, async verify() { providerCalled = true; throw new Error('must not execute'); } }],
    }), async (base) => {
      const response = await fetch(`${base}/v1/products/kyc/verifications`, {
        method: 'POST',
        headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
        body: JSON.stringify(evidenceRequest),
      });
      assert.equal(response.status, 503);
      assert.equal((await response.json()).error.code, 'verification_disabled_by_no_persistence_policy');
    });
    assert.equal(providerCalled, false);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test('does not write submitted identity markers or provider exception details to console output', async () => {
  const markers = ['identity-canary-7d91f', 'provider-secret-canary-4ac20'];
  const output = [];
  const methods = ['debug', 'info', 'log', 'warn', 'error'];
  const originals = new Map(methods.map((name) => [name, console[name]]));
  for (const name of methods) {
    console[name] = (...args) => output.push(args.map((value) => String(value)).join(' '));
  }
  const failingAdapter = {
    ...adapter,
    async verify() { throw new Error(markers[1]); },
  };
  try {
    await withServer(runtime({ providerAdapters: [failingAdapter] }), async (base) => {
      const response = await fetch(`${base}/v1/products/kyc/verifications`, {
        method: 'POST',
        headers: { authorization: 'Bearer ' + 'x'.repeat(40), 'content-type': 'application/json' },
        body: JSON.stringify({
          ...evidenceRequest,
          subject: { ...evidenceRequest.subject, reference: markers[0] },
        }),
      });
      assert.equal(response.status, 502);
      const body = await response.text();
      assert.equal(body.includes(markers[0]), false);
      assert.equal(body.includes(markers[1]), false);
    });
    const emitted = output.join('\n');
    for (const marker of markers) assert.equal(emitted.includes(marker), false);
  } finally {
    for (const name of methods) console[name] = originals.get(name);
  }
});
