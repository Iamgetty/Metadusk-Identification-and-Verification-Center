const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  },
});

const DII_ORIGIN = 'http://metadusk-dii-backend.internal';
const STATE_PREFIX = '/internal/dii-state-authority';
const STATE_ORIGIN = 'http://metadusk-dii-state-authority.internal';
const HOP = Object.freeze([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

function stripHop(headers) {
  const nominated = (headers.get('connection') ?? '')
    .split(',').map(value => value.trim().toLowerCase()).filter(Boolean);
  for (const name of HOP) headers.delete(name);
  for (const name of nominated) {
    if (/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) headers.delete(name);
  }
}

function backendRequest(request, origin, prefix = '', { stripCookies = false } = {}) {
  const incoming = new URL(request.url);
  const target = new URL(origin);
  target.pathname = prefix ? (incoming.pathname.slice(prefix.length) || '/') : incoming.pathname;
  target.search = incoming.search;

  const headers = new Headers(request.headers);
  stripHop(headers);
  headers.delete('host');
  headers.delete('forwarded');
  for (const name of [...headers.keys()]) {
    if (name.startsWith('x-forwarded-') || name === 'x-real-ip') headers.delete(name);
  }
  if (stripCookies) headers.delete('cookie');
  headers.set('x-forwarded-host', incoming.host);
  headers.set('x-forwarded-proto', incoming.protocol.slice(0, -1));
  headers.set('cache-control', 'no-store');

  return new Request(target, {
    method: request.method,
    headers,
    body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
    redirect: 'manual',
    duplex: 'half',
  });
}

function backendResponse(response, publicOrigin, prefix = '', privateOrigin = DII_ORIGIN,
  { stripCookies = false } = {}) {
  const headers = new Headers(response.headers);
  stripHop(headers);
  headers.set('cache-control', 'no-store');
  headers.set('x-content-type-options', 'nosniff');
  if (stripCookies) headers.delete('set-cookie');

  const location = headers.get('location');
  if (location) {
    try {
      const redirect = new URL(location, privateOrigin);
      if (redirect.origin === privateOrigin) {
        const publicUrl = new URL(publicOrigin);
        publicUrl.pathname = prefix + redirect.pathname;
        publicUrl.search = redirect.search;
        publicUrl.hash = redirect.hash;
        headers.set('location', publicUrl.toString());
      }
    } catch {
      headers.delete('location');
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function binding(env, name) {
  const value = env?.[name];
  return value && typeof value.fetch === 'function' ? value : null;
}

async function probe(request, env) {
  const backend = binding(env, 'DII_BACKEND');
  if (!backend) return false;
  try {
    return (await backend.fetch(backendRequest(request, DII_ORIGIN))).ok;
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Reject ambiguous path encodings before routing.
    if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: 'invalid_path' }, 400);

    // The State Authority is a service-to-service boundary. Never forward
    // browser cookies or accept a non-POST operation except the signer probe.
    if (url.pathname === STATE_PREFIX || url.pathname.startsWith(STATE_PREFIX + '/')) {
      const qualification = url.pathname === STATE_PREFIX + '/internal/qualification/signer';
      if ((qualification ? request.method !== 'GET' : request.method !== 'POST') || url.search) {
        return json({ error: 'not_found' }, 404);
      }
      const authority = binding(env, 'DII_STATE_AUTHORITY');
      if (!authority) {
        return json({
          service: 'metadusk-dii-edge',
          status: 'not_ready',
          reason: 'state_authority_binding_missing',
        }, 503);
      }
      try {
        const response = await authority.fetch(backendRequest(request, STATE_ORIGIN, STATE_PREFIX, {
          stripCookies: true,
        }));
        return backendResponse(response, url.origin, STATE_PREFIX, STATE_ORIGIN, {
          stripCookies: true,
        });
      } catch {
        return json({ error: 'dii_state_authority_unavailable' }, 503);
      }
    }

    if (request.method === 'GET' && url.pathname === '/health/live') {
      return json({ service: 'metadusk-dii-edge', status: 'alive' });
    }

    if (request.method === 'GET' && url.pathname === '/health/ready') {
      const ready = await probe(request, env);
      return json({
        service: 'metadusk-dii-edge',
        status: ready ? 'ready' : 'not_ready',
        backends: { dii: ready ? 'ready' : 'unavailable' },
      }, ready ? 200 : 503);
    }


    // Reserve the entire MAS namespace for direct, certificate-authenticated
    // private listeners. Normalize encoded path characters, repeated slashes,
    // trailing slashes and case before the deny decision so aliases cannot
    // reach the ordinary DII API origin through this public TLS-terminating edge.
    let candidatePath = url.pathname;
    for (let depth = 0; depth < 8; depth += 1) {
      // Reject encoded separators/control bytes at every decoding layer. This
      // prevents a later origin/router decode from changing the path boundary.
      if (/%(?:2f|5c|00)/i.test(candidatePath)) {
        return json({ error: 'invalid_path' }, 400);
      }
      let decodedPath;
      try {
        decodedPath = decodeURIComponent(candidatePath);
      } catch {
        return json({ error: 'invalid_path' }, 400);
      }
      if (decodedPath.includes('\\') || decodedPath.includes('\0')) {
        return json({ error: 'invalid_path' }, 400);
      }
      const normalizedPath = decodedPath.replace(/\/+/g, '/').replace(/\/+$/g, '').toLowerCase();
      if (normalizedPath === '/v1/mas' || normalizedPath.startsWith('/v1/mas/')) {
        return json({ error: 'not_found' }, 404);
      }
      if (decodedPath === candidatePath) break;
      candidatePath = decodedPath;
      if (depth === 7 && /%[0-9a-f]{2}/i.test(candidatePath)) {
        return json({ error: 'invalid_path' }, 400);
      }
    }

    const backend = binding(env, 'DII_BACKEND');
    if (!backend) {
      return json({
        service: 'metadusk-dii-edge',
        status: 'not_ready',
        reason: 'dii_backend_binding_missing',
      }, 503);
    }

    try {
      const response = await backend.fetch(backendRequest(request, DII_ORIGIN));
      return backendResponse(response, url.origin, '', DII_ORIGIN);
    } catch {
      return json({
        error: 'dii_backend_unavailable',
        message: 'Metadusk Identity is temporarily unavailable.',
      }, 503);
    }
  },
};
