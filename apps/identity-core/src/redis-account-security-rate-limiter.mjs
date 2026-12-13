import { createHmac } from 'node:crypto';
import { createConnection, isIP } from 'node:net';
import { connect as tlsConnect } from 'node:tls';

export const REDIS_RATE_LIMITER_CONTRACT_VERSION = '1.0.0';

const POLICIES = Object.freeze({
  authentication_login: { subject: [5, 900], ip: [30, 900] },
  identity_registration: { subject: [5, 3600], ip: [15, 3600] },
  password_reset_request: { subject: [3, 3600], ip: [10, 3600] },
  password_reset_complete: { subject: [5, 900], ip: [20, 900] },
  email_verification_request: { subject: [3, 3600], ip: [10, 3600] },
  email_verification_complete: { subject: [5, 900], ip: [20, 900] },
  mfa_login: { subject: [5, 900], ip: [20, 900] },
  mfa_enrollment_begin: { subject: [5, 3600], ip: [20, 3600] },
  mfa_enrollment_confirm: { subject: [5, 900], ip: [20, 900] },
  mfa_disable_challenge: { subject: [3, 900], ip: [10, 900] },
  mfa_disable: { subject: [3, 900], ip: [10, 900] },
  password_change: { subject: [5, 900], ip: [15, 900] },
  session_list: { subject: [20, 900], ip: [60, 900] },
  session_revoke: { subject: [10, 900], ip: [30, 900] },
  organisation_session_list: { subject: [20, 900], ip: [60, 900] },
  organisation_session_revoke: { subject: [10, 900], ip: [30, 900] },
  session_revoke_all: { subject: [3, 900], ip: [10, 900] },
  account_deletion_request: { subject: [2, 86400], ip: [5, 86400] },
  account_deletion_cancel: { subject: [3, 900], ip: [10, 900] },
});

const LUA = `
local first = redis.call('INCR', KEYS[1])
if first == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
local second = redis.call('INCR', KEYS[2])
if second == 1 then redis.call('EXPIRE', KEYS[2], ARGV[2]) end
if first > tonumber(ARGV[3]) or second > tonumber(ARGV[4]) then return 0 end
return 1
`;

function decodeKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) {
    throw new TypeError('IDENTITY_RATE_LIMIT_HMAC_KEY must be a 32-byte base64url key.');
  }
  const key = Buffer.from(value, 'base64url');
  if (key.length !== 32 || key.toString('base64url') !== value) throw new TypeError('Rate-limit HMAC key is invalid.');
  return key;
}
function digest(key, value) {
  return createHmac('sha256', key).update(value, 'utf8').digest('hex');
}
function respCommand(args) {
  const parts = [Buffer.from('*' + args.length + '\r\n')];
  for (const arg of args) {
    const value = Buffer.isBuffer(arg) ? arg : Buffer.from(String(arg));
    parts.push(Buffer.from('$' + value.length + '\r\n'), value, Buffer.from('\r\n'));
  }
  return Buffer.concat(parts);
}
const MAX_RESP_BUFFER_BYTES = 64 * 1024;
const MAX_RESP_BULK_BYTES = 16 * 1024;
const MAX_RESP_ARRAY_ITEMS = 32;

function parseResp(buffer, offset = 0, depth = 0) {
  if (buffer.length > MAX_RESP_BUFFER_BYTES) throw new Error('Redis response exceeded the protocol buffer limit.');
  if (offset >= buffer.length) return null;
  if (depth > 4) throw new Error('Redis response nesting is invalid.');
  const type = String.fromCharCode(buffer[offset]);
  const lineEnd = buffer.indexOf('\r\n', offset);
  if (lineEnd < 0) {
    if (buffer.length - offset > 128) throw new Error('Redis response line is too long.');
    return null;
  }
  if (lineEnd - offset > 128) throw new Error('Redis response line is too long.');
  const line = buffer.toString('utf8', offset + 1, lineEnd);
  const nextLine = lineEnd + 2;
  if (type === '+' || type === '-') return { value: line, error: type === '-', next: nextLine };
  if (type === ':') {
    if (!/^-?\d+$/.test(line)) throw new Error('Redis integer response is invalid.');
    const value = Number(line);
    if (!Number.isSafeInteger(value)) throw new Error('Redis integer response is out of range.');
    return { value, next: nextLine };
  }
  if (type === '$') {
    if (!/^-?\d+$/.test(line)) throw new Error('Redis bulk length is invalid.');
    const length = Number(line);
    if (length === -1) return { value: null, next: nextLine };
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_RESP_BULK_BYTES) {
      throw new Error('Redis bulk response length is out of range.');
    }
    const end = nextLine + length;
    if (end + 2 > buffer.length) return null;
    if (buffer[end] !== 13 || buffer[end + 1] !== 10) throw new Error('Redis bulk response terminator is invalid.');
    return { value: buffer.toString('utf8', nextLine, end), next: end + 2 };
  }
  if (type === '*') {
    if (!/^-?\d+$/.test(line)) throw new Error('Redis array length is invalid.');
    const count = Number(line);
    if (count === -1) return { value: null, next: nextLine };
    if (!Number.isSafeInteger(count) || count < 0 || count > MAX_RESP_ARRAY_ITEMS) {
      throw new Error('Redis array length is out of range.');
    }
    const values = [];
    let cursor = nextLine;
    for (let i = 0; i < count; i++) {
      const parsed = parseResp(buffer, cursor, depth + 1);
      if (!parsed) return null;
      if (parsed.error) throw new Error('Redis command failed.');
      values.push(parsed.value);
      cursor = parsed.next;
    }
    return { value: values, next: cursor };
  }
  throw new Error('Redis returned an unsupported RESP response.');
}
function createRedisRespClient(url) {
  const parsed = new URL(url);
  const activeSockets = new Set();
  let clientClosed = false;
  const host = parsed.hostname.replace(/^\[|\]$/g, ''), port = Number(parsed.port || (parsed.protocol === 'rediss:' ? 6380 : 6379));
  const database = parsed.pathname.length > 1 ? Number(parsed.pathname.slice(1)) : 0;
  if (!Number.isInteger(port) || port < 1 || port > 65535 || !Number.isSafeInteger(database) || database < 0) throw new TypeError('Redis URL port or database is invalid.');
  const auth = parsed.password ? (parsed.username ? ['AUTH', decodeURIComponent(parsed.username), decodeURIComponent(parsed.password)] : ['AUTH', decodeURIComponent(parsed.password)]) : null;
  const command = async args => {
    if (clientClosed) throw new Error('Redis client is closed.');
    const commands = [];
    if (auth) commands.push(auth);
    if (database > 0) commands.push(['SELECT', String(database)]);
    commands.push(args);
    const expected = commands.length;
    return new Promise((resolve, reject) => {
      let buffer = Buffer.alloc(0), completed = 0, finalValue;
      const socket = parsed.protocol === 'rediss:'
        ? tlsConnect({ host, port, ...(isIP(host) === 0 ? { servername: host } : {}), rejectUnauthorized: true })
        : createConnection({ host, port });
      let settled = false;
      activeSockets.add(socket);
      const finish = (error, value) => {
        if (settled) return; settled = true;
        activeSockets.delete(socket);
        socket.destroy();
        if (error) reject(error); else resolve(value);
      };
      socket.setTimeout(5000, () => finish(new Error('Redis request timed out.')));
      socket.once('close', () => {
        if (!settled) finish(new Error('Redis connection closed before the response completed.'));
      });
      socket.once(parsed.protocol === 'rediss:' ? 'secureConnect' : 'connect', () => {
        socket.write(Buffer.concat(commands.map(respCommand)));
      });
      socket.on('data', chunk => {
        buffer = Buffer.concat([buffer, chunk]);
        try {
          while (completed < expected) {
            const parsedReply = parseResp(buffer);
            if (!parsedReply) break;
            buffer = buffer.subarray(parsedReply.next);
            if (parsedReply.error) throw new Error('Redis command failed.');
            finalValue = parsedReply.value; completed++;
          }
          if (completed === expected) finish(null, finalValue);
        } catch { finish(new Error('Redis command failed.')); }
      });
      socket.once('error', () => finish(new Error('Redis connection failed.')));
    });
  };
  const close = async () => {
    if (clientClosed) return;
    clientClosed = true;
    for (const socket of activeSockets) socket.destroy();
    activeSockets.clear();
  };
  return {
    async eval(script, options) { return command(['EVAL', script, String(options.keys.length), ...options.keys, ...options.arguments]); },
    async ping() { return command(['PING']); },
    async quit() { await close(); },
    async disconnect() { await close(); },
    get isOpen() { return !clientClosed; },
  };
}
/**
 * Redis/Valkey limiter. Each invocation uses one atomic Lua script across the
 * subject and IP buckets. Redis is customer-owned; errors fail closed.
 */
export async function createRedisAccountSecurityRateLimiter({ env = process.env, client, clientFactory } = {}) {
  const url = env.IDENTITY_RATE_LIMIT_REDIS_URL;
  if (typeof url !== 'string' || !/^rediss?:\/\//.test(url)) throw new TypeError('IDENTITY_RATE_LIMIT_REDIS_URL must be a redis:// or rediss:// URL.');
  const parsedUrl = new URL(url);
  if (parsedUrl.search || parsedUrl.hash) throw new TypeError('Redis URL must not include query parameters or fragments.');
  const redisHost = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  if (parsedUrl.protocol === 'redis:' && !['localhost','127.0.0.1','::1'].includes(redisHost)) {
    throw new TypeError('Remote Redis rate-limit endpoints must use rediss:// TLS.');
  }
  const tenantId = env.IDENTITY_RATE_LIMIT_TENANT_ID;
  if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) throw new TypeError('IDENTITY_RATE_LIMIT_TENANT_ID is required.');
  if (env.IDENTITY_CUSTOMER_TENANT_ID && env.IDENTITY_CUSTOMER_TENANT_ID !== tenantId) throw new TypeError('Rate-limiter and identity tenant identifiers must match.');
  const hmacKey = decodeKey(env.IDENTITY_RATE_LIMIT_HMAC_KEY);
  if (!client) {
    if (typeof clientFactory === 'function') client = await clientFactory({ url });
    else {
      client = createRedisRespClient(url);
    }
  }
  if (!client || typeof client.eval !== 'function' || typeof client.ping !== 'function') {
    throw new TypeError('Redis client must implement eval() and ping().');
  }
  let closed = false;
  const limiter = async ({ action, subject, requestContext = {} } = {}) => {
    if (closed) return false;
    const policy = POLICIES[action];
    if (!policy) return false;
    if (typeof subject !== 'string' || !subject || subject.length > 256) return false;
    const ip = typeof requestContext.ipAddress === 'string' && requestContext.ipAddress.length <= 128
      ? requestContext.ipAddress : 'unknown';
    const tenant = tenantId;
    const slot = digest(hmacKey, tenant + ':' + action);
    const prefix = 'mdi:rl:v1:{' + slot + '}:';
    const subjectKey = prefix + 's:' + digest(hmacKey, subject);
    const ipKey = prefix + 'i:' + digest(hmacKey, ip);
    try {
      const result = await client.eval(LUA, {
        keys: [subjectKey, ipKey],
        arguments: [String(policy.subject[1]), String(policy.ip[1]), String(policy.subject[0]), String(policy.ip[0])],
      });
      return result === 1 || result === 1n || result === '1';
    } catch {
      return false;
    }
  };
  limiter.contractVersion = REDIS_RATE_LIMITER_CONTRACT_VERSION;
  limiter.healthCheck = async () => {
    if (closed) return false;
    try { return (await client.ping()) === 'PONG'; } catch { return false; }
  };
  limiter.close = async () => {
    if (closed) return;
    closed = true;
    hmacKey.fill(0);
    if (typeof client.quit === 'function' && client.isOpen) await client.quit();
    else if (typeof client.disconnect === 'function') await client.disconnect();
  };
  return limiter;
}
