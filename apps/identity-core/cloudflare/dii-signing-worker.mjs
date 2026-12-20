import { handleSigningRequest } from '../src/cloudflare-signing-worker.mjs';

const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: 'invalid_path' }, 400);
    return await handleSigningRequest(request, env, url.pathname) ?? json({ error: 'not_found' }, 404);
  },
};
