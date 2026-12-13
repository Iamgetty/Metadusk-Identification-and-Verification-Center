import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { createRedisAccountSecurityRateLimiter } from '../src/redis-account-security-rate-limiter.mjs';

const key = Buffer.alloc(32, 7).toString('base64url');

async function withRedisReply(reply, run) {
  const server = createServer(socket => {
    socket.on('data', () => socket.write(reply));
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  try {
    await run('redis://127.0.0.1:' + address.port);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

function env(url) {
  return {
    IDENTITY_RATE_LIMIT_REDIS_URL: url,
    IDENTITY_RATE_LIMIT_TENANT_ID: 'tenant-a',
    IDENTITY_RATE_LIMIT_HMAC_KEY: key,
  };
}

test('Redis limiter fails closed on an oversized RESP array declaration', async () => {
  await withRedisReply('*999999\r\n', async url => {
    const limiter = await createRedisAccountSecurityRateLimiter({ env: env(url) });
    try {
      assert.equal(await limiter({ action: 'authentication_login', subject: 'user-1', requestContext: { ipAddress: '127.0.0.1' } }), false);
    } finally {
      await limiter.close();
    }
  });
});

test('Redis limiter fails closed on a malformed bulk response terminator', async () => {
  await withRedisReply('$1\r\nx! ', async url => {
    const limiter = await createRedisAccountSecurityRateLimiter({ env: env(url) });
    try {
      assert.equal(await limiter({ action: 'authentication_login', subject: 'user-1', requestContext: { ipAddress: '127.0.0.1' } }), false);
    } finally {
      await limiter.close();
    }
  });
});

test('Redis limiter accepts a valid integer response from Redis', async () => {
  await withRedisReply(':1\r\n', async url => {
    const limiter = await createRedisAccountSecurityRateLimiter({ env: env(url) });
    try {
      assert.equal(await limiter({ action: 'authentication_login', subject: 'user-1', requestContext: { ipAddress: '127.0.0.1' } }), true);
    } finally {
      await limiter.close();
    }
  });
});

test('closing the Redis limiter aborts in-flight native connections', async () => {
  let received;
  let connectionClosed;
  const requestReceived = new Promise(resolve => { received = resolve; });
  const socketClosed = new Promise(resolve => { connectionClosed = resolve; });
  const server = createServer(socket => {
    socket.once('close', connectionClosed);
    socket.once('data', received);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  const limiter = await createRedisAccountSecurityRateLimiter({ env: env('redis://127.0.0.1:' + address.port) });
  try {
    const pending = limiter({ action: 'authentication_login', subject: 'user-1' });
    await requestReceived;
    await limiter.close();
    assert.equal(await pending, false);
    await socketClosed;
    assert.equal(await limiter({ action: 'authentication_login', subject: 'user-1' }), false);
  } finally {
    await limiter.close();
    await new Promise(resolve => server.close(resolve));
  }
});

test('Redis limiter accepts an IPv6 loopback endpoint configuration', async () => {
  const limiter = await createRedisAccountSecurityRateLimiter({ env: env('redis://[::1]:6379') });
  await limiter.close();
});

test('Redis limiter rejects ignored query parameters and fragments', async () => {
  await assert.rejects(
    createRedisAccountSecurityRateLimiter({ env: env('redis://localhost:6379/0?tls=false') }),
    /must not include query parameters or fragments/,
  );
  await assert.rejects(
    createRedisAccountSecurityRateLimiter({ env: env('redis://localhost:6379/0#ignored') }),
    /must not include query parameters or fragments/,
  );
});
