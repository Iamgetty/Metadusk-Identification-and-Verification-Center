import test from 'node:test';
import assert from 'node:assert/strict';
import { createEmailEgressProxy } from '../deploy/staging/email-egress-proxy.mjs';

async function withServer(fetchImpl, run) {
  const server = createEmailEgressProxy({ fetchImpl });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  try {
    assert.equal(server.headersTimeout, 10_000);
    assert.equal(server.requestTimeout, 15_000);
    assert.equal(server.timeout, 20_000);
    assert.equal(server.keepAliveTimeout, 5_000);
    assert.equal(server.maxRequestsPerSocket, 100);
    const address = server.address();
    await run('http://127.0.0.1:' + address.port);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

test('email egress proxy forwards only the fixed relay health endpoint', async () => {
  const calls = [];
  await withServer(async (url, options) => {
    calls.push({ url: String(url), options });
    return Response.json({ configured: true });
  }, async base => {
    const response = await fetch(base + '/health');
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { configured: true });
    assert.deepEqual(calls.map(call => call.url), ['https://metadusk-dii-email-relay.metadusk.workers.dev/health']);
  });
});

test('email egress proxy forwards signed Resend provider health checks', async () => {
  const calls = [];
  await withServer(async (url, options) => {
    calls.push({ url: String(url), options });
    return Response.json({ configured: true, resendReady: true });
  }, async base => {
    const response = await fetch(base + '/health/provider', {
      headers: { authorization: 'Bearer ' + 'A'.repeat(160) },
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { configured: true, resendReady: true });
    assert.equal(calls[0].url, 'https://metadusk-dii-email-relay.metadusk.workers.dev/health/provider');
  });
});

test('email egress proxy forwards signed requests to the fixed Worker and rejects open-proxy paths', async () => {
  const calls = [];
  await withServer(async (url, options) => {
    calls.push({ url: String(url), options });
    return Response.json({ accepted: true });
  }, async base => {
    const response = await fetch(base + '/send', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'A'.repeat(160), 'content-type': 'application/json' },
      body: JSON.stringify({ to: 'user@example.test', purpose: 'email_verification' }),
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { accepted: true });
    assert.equal(calls[0].url, 'https://metadusk-dii-email-relay.metadusk.workers.dev/send');
    assert.equal(calls[0].options.method, 'POST');
    assert.equal(calls[0].options.headers.authorization, 'Bearer ' + 'A'.repeat(160));
    const denied = await fetch(base + '/fetch?url=https://example.com');
    assert.equal(denied.status, 404);
    assert.equal(calls.length, 1);
  });
});

test('email egress proxy rejects missing DII assertions and oversized payloads', async () => {
  await withServer(async () => {
    throw new Error('Upstream must not be contacted.');
  }, async base => {
    const denied = await fetch(base + '/send', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    });
    assert.equal(denied.status, 401);
    const large = await fetch(base + '/send', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'A'.repeat(160), 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'X'.repeat(17000) }),
    });
    assert.equal(large.status, 413);
  });
});

test('email egress proxy exposes only the fixed public Cloudflare Access signing-key endpoint', async () => {
  const calls = [];
  await withServer(async (url, options) => {
    calls.push({ url: String(url), options });
    return Response.json({ keys: [{ kid: 'synthetic' }] });
  }, async base => {
    const response = await fetch(base + '/access/certs');
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { keys: [{ kid: 'synthetic' }] });
    assert.equal(calls[0].url, 'https://lucky-hall-c3f1.cloudflareaccess.com/cdn-cgi/access/certs');
    assert.equal(calls[0].options.redirect, 'error');
    const denied = await fetch(base + '/access/certs?url=https://attacker.example');
    assert.equal(denied.status, 404);
    assert.equal(calls.length, 1);
  });
});

test('email egress proxy rejects oversized upstream response bodies', async () => {
  await withServer(async () => new Response('X'.repeat(65537)), async base => {
    const response = await fetch(base + '/send', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'A'.repeat(160), 'content-type': 'application/json' },
      body: JSON.stringify({ to: 'user@example.test', purpose: 'email_verification' }),
    });
    assert.equal(response.status, 502);
    assert.deepEqual(await response.json(), { error: 'email_relay_unavailable' });
  });
});


test('email egress proxy bounds upstream health and Access certificate responses before forwarding', async () => {
  const oversized = () => new Response('X'.repeat(65537));
  await withServer(oversized, async base => {
    const health = await fetch(base + '/health');
    assert.equal(health.status, 503);
    assert.deepEqual(await health.json(), { configured: false });

    const providerHealth = await fetch(base + '/health/provider', {
      headers: { authorization: 'Bearer ' + 'A'.repeat(160) },
    });
    assert.equal(providerHealth.status, 503);
    assert.deepEqual(await providerHealth.json(), { configured: false, resendReady: false });

    const certificates = await fetch(base + '/access/certs');
    assert.equal(certificates.status, 503);
    assert.deepEqual(await certificates.json(), { keys: [] });
  });
});
