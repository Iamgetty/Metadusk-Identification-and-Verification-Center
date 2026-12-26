import test from 'node:test';
import assert from 'node:assert/strict';
import probe from '../cloudflare/qualification-probe.mjs';

const token = 'probe-test-token-' + 'x'.repeat(32);
const signerReady = {
  status: 'ready', signatureVerified: true, activeKid: 'test-kid', keyIds: ['test-kid'],
};
const guarantees = {
  independentWitness: true,
  witnessTenantIsolation: true,
  immutableArchive: true,
  encryptedArchive: true,
  pointInTimeRecovery: true,
  archiveConsistent: true,
};
function request() {
  return new Request('https://probe.example.test/run', {
    method: 'POST', headers: { authorization: 'Bearer ' + token },
  });
}
function environment({ signer = signerReady, witness = guarantees, authorityResponse = null } = {}) {
  const calls = [];
  const env = {
    PROBE_TOKEN: token,
    DII_STATE_AUTHORITY_TOKEN: 'authority-test-token-' + 'y'.repeat(32),
    DII_STATE_AUTHORITY: {
      async fetch(input) {
        const url = new URL(input.url);
        calls.push(url.pathname);
        if (url.pathname === '/internal/qualification/signer') {
          if (authorityResponse) return authorityResponse;
          return Response.json({ ok: true, result: signer });
        }
        if (url.pathname.endsWith('/healthCheck')) {
          return Response.json({ ok: true, result: { guarantees: witness } });
        }
        if (url.pathname.endsWith('/appendAuditEvent')) {
          return Response.json({ ok: true, result: { receiptId: 'synthetic-receipt' } });
        }
        if (url.pathname.endsWith('/verifyAuditHistory')) {
          return Response.json({ ok: true, result: {
            proof: { receiptId: 'synthetic-receipt' },
            inclusionProof: { leaf: { receiptId: 'synthetic-receipt' } },
            checkpoint: { tenantId: JSON.parse(await input.clone().text()).tenantId },
          } });
        }
        return Response.json({ ok: false, error: 'not_found' }, { status: 404 });
      },
    },
  };
  return { env, calls };
}

test('qualification probe does not contact the witness or append audit when signer is not ready', async () => {
  const { env, calls } = environment({ signer: { ...signerReady, signatureVerified: false } });
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 503);
  assert.equal(body.stage, 'signer');
  assert.equal(body.diagnostic, 'SIGNER_NOT_READY');
  assert.deepEqual(calls, ['/internal/qualification/signer']);
  assert.equal(body.results.syntheticReceiptAppended, false);
});

test('qualification probe fails closed when any required witness durability guarantee is false or missing', async () => {
  for (const field of Object.keys(guarantees)) {
    for (const value of [false, undefined]) {
      const witness = { ...guarantees, [field]: value };
      const { env, calls } = environment({ witness });
      const response = await probe.fetch(request(), env);
      const body = await response.json();
      assert.equal(response.status, 503, field + '=' + value);
      assert.equal(body.stage, 'witness_health', field + ' stage');
      assert.equal(body.diagnostic, 'WITNESS_NOT_READY', field + ' diagnostic');
      assert.equal(body.results.witnessReady, false, field + ' readiness');
      assert.equal(body.results.syntheticReceiptAppended, false, field + ' append');
      assert.equal(calls.some(path => path.endsWith('/appendAuditEvent')), false, field + ' must not append');
    }
  }
});

test('qualification probe appends and verifies a synthetic receipt only after signer and witness readiness', async () => {
  const { env, calls } = environment();
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 200);
  assert.equal(body.ok, true);
  assert.deepEqual(body.results, {
    signerReady: true, witnessReady: true,
    syntheticReceiptAppended: true, syntheticReceiptVerified: true,
  });
  assert.deepEqual(calls.map(path => path.split('/').at(-1)), [
    'signer', 'healthCheck', 'appendAuditEvent', 'verifyAuditHistory',
  ]);
});


test('qualification probe rejects authority responses with a non-JSON content type', async () => {
  const { env, calls } = environment({
    authorityResponse: new Response('{"ok":true}', {
      status: 200, headers: { 'content-type': 'text/plain' },
    }),
  });
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 503);
  assert.equal(body.stage, 'signer');
  assert.equal(body.diagnostic, 'AUTHORITY_INVALID_RESPONSE_200');
  assert.deepEqual(calls, ['/internal/qualification/signer']);
});

test('qualification probe rejects oversized authority responses before parsing', async () => {
  const oversized = JSON.stringify({ ok: true, padding: 'x'.repeat(17 * 1024) });
  const { env, calls } = environment({
    authorityResponse: new Response(oversized, {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'content-length': String(new TextEncoder().encode(oversized).byteLength),
      },
    }),
  });
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 503);
  assert.equal(body.stage, 'signer');
  assert.equal(body.diagnostic, 'AUTHORITY_RESPONSE_TOO_LARGE_200');
  assert.deepEqual(calls, ['/internal/qualification/signer']);
});


test('qualification probe enforces the authority response limit when content-length is absent', async () => {
  const payload = new TextEncoder().encode(JSON.stringify({
    ok: true, padding: 'x'.repeat(17 * 1024),
  }));
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(payload.slice(0, 4096));
      controller.enqueue(payload.slice(4096));
      controller.close();
    },
  });
  const { env, calls } = environment({
    authorityResponse: new Response(stream, {
      status: 200, headers: { 'content-type': 'application/json' },
    }),
  });
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 503);
  assert.equal(body.stage, 'signer');
  assert.equal(body.diagnostic, 'AUTHORITY_RESPONSE_TOO_LARGE_200');
  assert.deepEqual(calls, ['/internal/qualification/signer']);
});

test('qualification probe rejects invalid UTF-8 authority response bodies', async () => {
  const { env, calls } = environment({
    authorityResponse: new Response(new Uint8Array([0x7b, 0xff, 0x7d]), {
      status: 200, headers: { 'content-type': 'application/json' },
    }),
  });
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 503);
  assert.equal(body.stage, 'signer');
  assert.equal(body.diagnostic, 'AUTHORITY_INVALID_RESPONSE_200');
  assert.deepEqual(calls, ['/internal/qualification/signer']);
});


test('qualification probe does not reflect an unrecognized upstream error string', async () => {
  const privateDiagnostic = 'PRIVATE_DATABASE_PASSWORD_TOKEN';
  const { env, calls } = environment({
    authorityResponse: Response.json({ ok: false, error: privateDiagnostic }, { status: 503 }),
  });
  const response = await probe.fetch(request(), env);
  const body = await response.json();
  assert.equal(response.status, 503);
  assert.equal(body.stage, 'signer');
  assert.equal(body.diagnostic, 'AUTHORITY_HTTP_503_UNSPECIFIED');
  assert.equal(JSON.stringify(body).includes(privateDiagnostic), false);
  assert.deepEqual(calls, ['/internal/qualification/signer']);
});
