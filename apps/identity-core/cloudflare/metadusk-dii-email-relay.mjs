const SHARED_OIDC_ORIGIN = "https://metadusk-identity.metadusk.workers.dev";
const SHARED_OIDC_PATH = "/aws-email-oidc";
const RELAY_AUDIENCE = "metadusk-dii-email-relay";
const RESEND_ENDPOINT = "https://api.resend.com/emails";
const encoder = new TextEncoder();
let cachedJwks = null;
let cachedJwksUrl = null;
let cachedJwksUntil = 0;

const validEmail = value => typeof value === "string" && value.length <= 254 &&
  /^[A-Za-z0-9.!#$%&'*+/=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$/.test(value);

function configuredSender(env) {
  const from = env?.DII_EMAIL_FROM;
  const match = typeof from === "string"
    ? /^Metadusk Identity <([^<>\\s]+)>$/.exec(from)
    : null;
  if (!match || !validEmail(match[1])) return null;
  return from;
}
function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, character => character.charCodeAt(0));
}
function decodeJsonPart(value) {
  return JSON.parse(new TextDecoder().decode(decodeBase64Url(value)));
}
async function readLimitedJson(request, maxBytes) {
  const reader = request.body?.getReader();
  if (!reader) return {};
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw Object.assign(new Error("Payload too large."), { status: 413 });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const value = JSON.parse(new TextDecoder().decode(bytes));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const bodySha256 = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
  return { value, bodySha256 };
}
function oidcIssuer(env) {
  const value = env?.DII_OIDC_ISSUER;
  if (typeof value !== "string") throw new Error("DII OIDC issuer is not configured.");
  let url;
  try { url = new URL(value); } catch { throw new Error("DII OIDC issuer is invalid."); }
  if (url.href !== SHARED_OIDC_ORIGIN + SHARED_OIDC_PATH ||
      url.protocol !== "https:" || url.origin !== SHARED_OIDC_ORIGIN ||
      url.pathname !== SHARED_OIDC_PATH || url.username || url.password || url.search || url.hash) {
    throw new Error("DII OIDC issuer must use the shared Metadusk Workers hostname.");
  }
  return url.href;
}
function isValidOidcIssuer(env) {
  try { oidcIssuer(env); return true; } catch { return false; }
}
async function getJwks(env) {
  const issuer = oidcIssuer(env);
  const jwksUrl = issuer + "/jwks";
  if (cachedJwks && cachedJwksUrl === jwksUrl && cachedJwksUntil > Date.now()) return cachedJwks;
  const response = await fetch(jwksUrl, {
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(5000),
    redirect: "manual"
  });
  if (!response.ok) throw new Error("DII public signing keys are unavailable.");
  const document = await response.json();
  if (!document || !Array.isArray(document.keys) || document.keys.length < 1 || document.keys.length > 10) {
    throw new Error("DII public signing key set is invalid.");
  }
  cachedJwks = document.keys.filter(key => key.kty === "EC" && key.crv === "P-384" && key.alg === "ES384" &&
    key.use === "sig" && typeof key.kid === "string" && typeof key.x === "string" && typeof key.y === "string");
  if (cachedJwks.length < 1) throw new Error("DII ES384 signing key is unavailable.");
  cachedJwksUrl = jwksUrl;
  cachedJwksUntil = Date.now() + 300000;
  return cachedJwks;
}
async function verifyRelayAssertion(request, purpose, env, bodySha256 = null) {
  let issuer;
  try { issuer = oidcIssuer(env); } catch { return false; }
  const authorization = request.headers.get("authorization") || "";
  const match = /^Bearer ([A-Za-z0-9_.-]{100,4096})$/.exec(authorization);
  if (!match) return false;
  const parts = match[1].split(".");
  if (parts.length !== 3) return false;
  let header, claims;
  try {
    header = decodeJsonPart(parts[0]);
    claims = decodeJsonPart(parts[1]);
  } catch { return false; }
  const now = Math.floor(Date.now() / 1000);
  if (header.alg !== "ES384" || header.typ !== "JWT" || typeof header.kid !== "string" ||
      claims.iss !== issuer || claims.sub !== "metadusk-dii-identity" ||
      claims.aud !== RELAY_AUDIENCE || claims.purpose !== purpose ||
      ((purpose === "email_verification" || purpose === "password_reset") &&
        (typeof bodySha256 !== "string" || !/^[a-f0-9]{64}$/.test(bodySha256) || claims.body_sha256 !== bodySha256)) ||
      ((purpose !== "email_verification" && purpose !== "password_reset") && claims.body_sha256 !== undefined) ||
      !Number.isInteger(claims.iat) || !Number.isInteger(claims.exp) ||
      claims.iat > now + 30 || claims.exp <= now || claims.exp - claims.iat > 60 ||
      typeof claims.jti !== "string" || claims.jti.length < 20) return false;
  try {
    const keys = await getJwks(env);
    const jwk = keys.find(key => key.kid === header.kid);
    if (!jwk) return false;
    const publicKey = await crypto.subtle.importKey("jwk", jwk, {
      name: "ECDSA", namedCurve: "P-384"
    }, false, ["verify"]);
    return await crypto.subtle.verify({
      name: "ECDSA", hash: "SHA-384"
    }, publicKey, decodeBase64Url(parts[2]), encoder.encode(parts[0] + "." + parts[1]));
  } catch {
    return false;
  }
}

async function sendResend(input, env) {
  const response = await fetch(RESEND_ENDPOINT, {
    method: "POST",
    headers: {
      authorization: "Bearer " + env.RESEND_API_KEY,
      "content-type": "application/json",
      "Idempotency-Key": input.idempotencyKey
    },
    body: JSON.stringify({
      from: configuredSender(env),
      to: [input.to],
      subject: input.subject,
      text: input.text,
      tags: [
        { name: "service", value: "metadusk-identity" },
        { name: "purpose", value: input.purpose }
      ]
    }),
    signal: AbortSignal.timeout(10000),
    redirect: "manual"
  });
  if (!response.ok) {
    // Do not expose provider response bodies, recipient data, or credentials to callers.
    // Cancel the unread response stream so rejected provider bodies are not retained.
    await response.body?.cancel().catch(() => undefined);
    throw new Error("Resend rejected the transactional email (" + response.status + ").");
  }
  const result = await response.json();
  if (typeof result.id !== "string" || result.id.length > 128) {
    throw new Error("Resend returned an invalid message identifier.");
  }
  return { accepted: true, messageId: result.id };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      const resendConfigured = Boolean(env.RESEND_API_KEY && env.RESEND_API_KEY.startsWith("re_"));
      const senderConfigured = Boolean(configuredSender(env));
      try {
        const keys = await getJwks(env);
        const ready = Boolean(keys.length && resendConfigured && senderConfigured);
        return Response.json({
          configured: ready,
          issuerConfigured: true,
          jwksAvailable: true,
          resendConfigured,
          keyCount: keys.length,
          jwksUrl: oidcIssuer(env) + "/jwks"
        }, { status: ready ? 200 : 503 });
      } catch (error) {
        return Response.json({
          configured: false,
          issuerConfigured: isValidOidcIssuer(env),
          jwksAvailable: false,
          resendConfigured,
          jwksUrl: isValidOidcIssuer(env) ? oidcIssuer(env) + "/jwks" : null,
          error: "DII OIDC issuer or public signing keys are unavailable."
        }, { status: 503 });
      }
    }
    if (request.method === "GET" && url.pathname === "/health/provider") {
      if (!env.RESEND_API_KEY || !env.RESEND_API_KEY.startsWith("re_") || !configuredSender(env)) {
        return Response.json({ configured: false, resendReady: false }, { status: 503 });
      }
      if (!isValidOidcIssuer(env)) return Response.json({ configured: false, resendReady: false }, { status: 503 });
      if (!await verifyRelayAssertion(request, "email_provider_check", env)) {
        return new Response("Unauthorized", { status: 401 });
      }
      return Response.json({ configured: true, resendReady: true });
    }
    if (request.method !== "POST" || url.pathname !== "/send") return new Response("Not found", { status: 404 });
    if (!env.RESEND_API_KEY || !env.RESEND_API_KEY.startsWith("re_") || !configuredSender(env) || !isValidOidcIssuer(env)) {
      return new Response("Email relay not configured", { status: 503 });
    }
    if (Number(request.headers.get("content-length") || 0) > 16000) return new Response("Payload too large", { status: 413 });

    let input;
    try {
      input = await readLimitedJson(request, 16000);
    } catch (error) {
      if (error?.status === 413) return new Response("Payload too large", { status: 413 });
      return new Response("Invalid JSON", { status: 400 });
    }
    const { value: payload, bodySha256 } = input || {};
    const { to, subject, text, purpose, idempotencyKey } = payload || {};
    if (!validEmail(to) || typeof subject !== "string" || subject.length > 160 ||
        typeof text !== "string" || text.length > 10000 ||
        !["email_verification", "password_reset"].includes(purpose) ||
        typeof idempotencyKey !== "string" || !/^dii-[a-f0-9]{64}$/.test(idempotencyKey)) {
      return new Response("Invalid email payload", { status: 400 });
    }
    if (!await verifyRelayAssertion(request, purpose, env, bodySha256)) return new Response("Unauthorized", { status: 401 });
    try {
      return Response.json(await sendResend({ to, subject, text, purpose, idempotencyKey }, env));
    } catch {
      return new Response("Email delivery failed", { status: 502 });
    }
  }
};
