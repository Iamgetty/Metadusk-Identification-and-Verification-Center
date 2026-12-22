import http from 'node:http';

const WORKER_BASE = 'https://metadusk-dii-email-relay.metadusk.workers.dev';
const MAX_BODY_BYTES = 16000;
const PORT = Number(process.env.DII_EMAIL_EGRESS_PORT || '8080');
const BIND_HOST = process.env.DII_EMAIL_EGRESS_BIND_HOST || '0.0.0.0';

async function readLimitedResponse(response, maxBytes = 65536) {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw new Error('Upstream response too large.');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, size);
}

async function readLimitedBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('Payload too large.'), { status: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function createEmailEgressProxy({ fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');
  const server = http.createServer(async (request, response) => {
    const url = new URL(request.url || '/', 'http://dii-email-egress.local');
    if (request.method === 'GET' && url.pathname === '/live') {
      response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      response.end('{"ok":true}');
      return;
    }
    if (request.method === 'GET' && url.pathname === '/access/certs' && url.search === '') {
      try {
        const upstream = await fetchImpl('https://lucky-hall-c3f1.cloudflareaccess.com/cdn-cgi/access/certs', {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(5000),
          redirect: 'error',
        });
        const body = await readLimitedResponse(upstream);
        if (body.length > 65536) throw new Error('Access signing-key response too large.');
        response.writeHead(upstream.status, {
          'content-type': upstream.headers.get('content-type') || 'application/json',
          'cache-control': 'no-store',
        });
        response.end(body);
      } catch {
        response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end('{"keys":[]}');
      }
      return;
    }
    if (request.method === 'GET' && url.pathname === '/health/provider') {
      const authorization = request.headers.authorization || '';
      if (!/^Bearer [A-Za-z0-9_.-]{100,4096}$/.test(authorization)) {
        response.writeHead(401, { 'cache-control': 'no-store' });
        response.end('Unauthorized');
        return;
      }
      try {
        const upstream = await fetchImpl(WORKER_BASE + '/health/provider', {
          headers: { authorization },
          signal: AbortSignal.timeout(12000),
          redirect: 'error',
        });
        const body = await readLimitedResponse(upstream);
        response.writeHead(upstream.status, {
          'content-type': upstream.headers.get('content-type') || 'application/json',
          'cache-control': 'no-store',
        });
        response.end(body);
      } catch {
        response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end('{"configured":false,"resendReady":false}');
      }
      return;
    }
    if (request.method === 'GET' && url.pathname === '/health') {
      try {
        const upstream = await fetchImpl(WORKER_BASE + '/health', {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(5000),
          redirect: 'error',
        });
        const responseBody = await readLimitedResponse(upstream);
        response.writeHead(upstream.status, {
          'content-type': upstream.headers.get('content-type') || 'application/json',
          'cache-control': 'no-store',
        });
        response.end(responseBody);
      } catch {
        response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end('{"configured":false}');
      }
      return;
    }
    if (request.method !== 'POST' || url.pathname !== '/send') {
      response.writeHead(404, { 'cache-control': 'no-store' });
      response.end('Not found');
      return;
    }
    if (!/^Bearer [A-Za-z0-9_.-]{100,4096}$/.test(request.headers.authorization || '') ||
        !String(request.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
      response.writeHead(401, { 'cache-control': 'no-store' });
      response.end('Unauthorized');
      return;
    }
    try {
      const body = await readLimitedBody(request);
      const upstream = await fetchImpl(WORKER_BASE + '/send', {
        method: 'POST',
        headers: {
          authorization: request.headers.authorization,
          'content-type': 'application/json',
        },
        body,
        signal: AbortSignal.timeout(12000),
        redirect: 'error',
      });
      const responseBody = await readLimitedResponse(upstream);
      response.writeHead(upstream.status, {
        'content-type': upstream.headers.get('content-type') || 'application/json',
        'cache-control': 'no-store',
      });
      response.end(responseBody);
    } catch (error) {
      const status = error?.status === 413 ? 413 : 502;
      response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      response.end(status === 413 ? '{"error":"payload_too_large"}' : '{"error":"email_relay_unavailable"}');
    }
  });
  // Bound slow-client and keep-alive resource use on this private host-network proxy.
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.timeout = 20_000;
  server.keepAliveTimeout = 5_000;
  server.maxRequestsPerSocket = 100;
  return server;
}

if (process.argv[1] && import.meta.url === new URL('file://' + process.argv[1]).href) {
  const server = createEmailEgressProxy();
  server.listen(PORT, BIND_HOST, () => process.stdout.write('DII email egress proxy listening on ' + PORT + '\n'));
}
