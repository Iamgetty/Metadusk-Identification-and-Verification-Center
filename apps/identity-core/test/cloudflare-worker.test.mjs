import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/cloudflare-worker.mjs";

test("liveness is local and does not require a backend", async () => {
  const response = await worker.fetch(new Request("https://identity.example/health/live"), {});
  assert.equal(response.status, 200);
  assert.equal((await response.json()).status, "alive");
});

test("readiness fails closed when the service binding is absent", async () => {
  const response = await worker.fetch(new Request("https://identity.example/health/ready"), {});
  assert.equal(response.status, 503);
  assert.deepEqual((await response.json()).backends, { dii: "unavailable", mts: "unavailable" });
});

test("readiness reflects backend health and does not leak backend response", async () => {
  const env = {
    DII_BACKEND: { fetch: async request => { assert.equal(new URL(request.url).pathname, "/health/ready"); return new Response("private DII detail", { status: 200 }); } },
    MTS_BACKEND: { fetch: async request => { assert.equal(new URL(request.url).pathname, "/health/ready"); return new Response("private MTS detail", { status: 200 }); } },
  };
  const response = await worker.fetch(new Request("https://identity.example/health/ready"), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { service: "metadusk-identity-edge", status: "ready", backends: { dii: "ready", mts: "ready" } });
});

test("API requests use only the fixed service binding and preserve auth/cookie headers", async () => {
  let observed;
  const env = { DII_BACKEND: { fetch: async request => {
    observed = request;
    return new Response(JSON.stringify({ ok: true }), { status: 201, headers: { "content-type": "application/json" } });
  } } };
  const request = new Request("https://identity.example/v1/sessions?source=web", {
    method: "POST",
    headers: { authorization: "Bearer synthetic-token", cookie: "__Host-mdi_session=synthetic" },
    body: JSON.stringify({ email: "test@example.invalid" }),
  });
  const response = await worker.fetch(request, env);
  assert.equal(new URL(observed.url).origin, "http://metadusk-dii-backend.internal");
  assert.equal(new URL(observed.url).pathname, "/v1/sessions");
  assert.equal(new URL(observed.url).search, "?source=web");
  assert.equal(observed.headers.get("authorization"), "Bearer synthetic-token");
  assert.equal(observed.headers.get("cookie"), "__Host-mdi_session=synthetic");
  assert.equal(observed.headers.get("x-forwarded-host"), "identity.example");
  assert.equal(observed.headers.get("x-forwarded-proto"), "https");
  assert.equal(response.status, 201);
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("client-supplied proxy metadata is removed before trusted forwarding values are set", async () => {
  let observed;
  const env = { DII_BACKEND: { fetch: async request => {
    observed = request;
    return new Response("ok");
  } } };
  const request = new Request("https://identity.example/v1/check", {
    headers: {
      "forwarded": "for=203.0.113.99;host=attacker.example;proto=http",
      "x-forwarded-for": "203.0.113.99",
      "x-forwarded-host": "attacker.example",
      "x-forwarded-proto": "http",
      "x-forwarded-port": "81",
      "x-forwarded-server": "attacker.example",
      "x-forwarded-prefix": "/admin",
      "x-real-ip": "203.0.113.99",
    },
  });
  await worker.fetch(request, env);
  assert.equal(observed.headers.has("forwarded"), false);
  assert.equal(observed.headers.has("x-forwarded-for"), false);
  assert.equal(observed.headers.get("x-forwarded-host"), "identity.example");
  assert.equal(observed.headers.get("x-forwarded-proto"), "https");
  assert.equal(observed.headers.has("x-forwarded-port"), false);
  assert.equal(observed.headers.has("x-forwarded-server"), false);
  assert.equal(observed.headers.has("x-forwarded-prefix"), false);
  assert.equal(observed.headers.has("x-real-ip"), false);
});

test("path beginning with double slash cannot override the fixed backend origin", async () => {
  let observed;
  const env = { DII_BACKEND: { fetch: async request => {
    observed = request;
    return new Response("ok");
  } } };
  const request = new Request("https://identity.example//attacker.example/collect?x=1");
  await worker.fetch(request, env);
  assert.equal(new URL(observed.url).origin, "http://metadusk-dii-backend.internal");
  assert.equal(new URL(observed.url).pathname, "//attacker.example/collect");
});

test("connection-nominated request and response headers are stripped", async () => {
  let observed;
  const env = { DII_BACKEND: { fetch: async request => {
    observed = request;
    return new Response("ok", {
      headers: {
        connection: "x-backend-private, keep-alive",
        "x-backend-private": "must-not-cross",
        "keep-alive": "timeout=5",
      },
    });
  } } };
  const request = new Request("https://identity.example/v1/check", {
    headers: {
      connection: "x-request-private, keep-alive",
      "x-request-private": "must-not-cross",
    },
  });
  const response = await worker.fetch(request, env);
  assert.equal(observed.headers.has("connection"), false);
  assert.equal(observed.headers.has("keep-alive"), false);
  assert.equal(observed.headers.has("x-request-private"), false);
  assert.equal(response.headers.has("connection"), false);
  assert.equal(response.headers.has("keep-alive"), false);
  assert.equal(response.headers.has("x-backend-private"), false);
});

test("internal backend redirects are rewritten to the public request origin", async () => {
  const env = { DII_BACKEND: { fetch: async () => new Response(null, {
    status: 302,
    headers: { location: "http://metadusk-dii-backend.internal/authorize?client=web" },
  }) } };
  const response = await worker.fetch(new Request("https://identity.example/login"), env);
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "https://identity.example/authorize?client=web");
});

test("backend failures return a generic 503 without exposing exception text", async () => {
  const env = { DII_BACKEND: { fetch: async () => { throw new Error("secret host and credentials"); } } };
  const response = await worker.fetch(new Request("https://identity.example/v1/identities"), env);
  assert.equal(response.status, 503);
  const body = await response.text();
  assert.equal(body.includes("secret host"), false);
  assert.match(body, /dii_backend_unavailable/);
});

test("encoded path separators and NUL are rejected before DII/MTS routing", async () => {
  let backendCalled = false;
  const env = {
    DII_BACKEND: { fetch: async () => { backendCalled = true; return new Response("unexpected"); } },
    MTS_BACKEND: { fetch: async () => { backendCalled = true; return new Response("unexpected"); } },
  };
  for (const path of ["/mts%2Fv1/identities", "/mts%5Cv1/identities", "/v1/%00admin"]) {
    const response = await worker.fetch(new Request("https://identity.example" + path), env);
    assert.equal(response.status, 400, path);
    assert.deepEqual(await response.json(), { error: "invalid_path" });
  }
  assert.equal(backendCalled, false);
});

test("MTS-prefixed requests route only to the MTS service and strip the public prefix", async () => {
  let seen;
  const env = {
    DII_BACKEND: { fetch: async () => { throw new Error("DII must not receive MTS traffic"); } },
    MTS_BACKEND: { fetch: async request => { seen=request; return new Response('{"status":"ok"}',{status:200}); } },
  };
  const response = await worker.fetch(new Request("https://identity.example/mts/v1/products?x=1"),env);
  assert.equal(response.status,200);
  assert.equal(new URL(seen.url).origin,"http://metadusk-mts-backend.internal");
  assert.equal(new URL(seen.url).pathname,"/v1/products");
  assert.equal(new URL(seen.url).search,"?x=1");
});
test("MTS shared-host requests preserve bearer auth but never forward DII cookies", async () => {
  let mtsRequest;
  let diiCalled = false;
  const env = {
    DII_BACKEND: { fetch: async () => { diiCalled = true; return new Response("wrong backend"); } },
    MTS_BACKEND: { fetch: async request => { mtsRequest = request; return new Response("ok"); } },
  };
  const response = await worker.fetch(new Request("https://identity.example/mts/v1/verifications", {
    method: "POST",
    headers: {
      authorization: "Bearer synthetic-mts-token",
      cookie: "__Host-mdi_session=synthetic-dii-session",
      "content-type": "application/json",
    },
    body: JSON.stringify({ synthetic: true }),
  }), env);
  assert.equal(response.status, 200);
  assert.equal(diiCalled, false);
  assert.equal(new URL(mtsRequest.url).pathname, "/v1/verifications");
  assert.equal(mtsRequest.headers.get("authorization"), "Bearer synthetic-mts-token");
  assert.equal(mtsRequest.headers.has("cookie"), false);
});

test("MTS responses cannot set host-scoped cookies and internal redirects retain the MTS prefix", async () => {
  const env = {
    MTS_BACKEND: { fetch: async () => new Response(null, {
      status: 302,
      headers: {
        location: "http://metadusk-mts-backend.internal/oauth/callback?state=synthetic",
        "set-cookie": "__Host-mts_session=should-not-cross; Secure; HttpOnly; Path=/",
      },
    }) },
  };
  const response = await worker.fetch(new Request("https://identity.example/mts/login"), env);
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "https://identity.example/mts/oauth/callback?state=synthetic");
  assert.equal(response.headers.has("set-cookie"), false);
});

test("DII and MTS readiness are both required and reported independently", async () => {
  const env={
    DII_BACKEND:{fetch:async()=>new Response("ok",{status:200})},
    MTS_BACKEND:{fetch:async()=>new Response("down",{status:503})},
  };
  const response=await worker.fetch(new Request("https://identity.example/health/ready"),env);
  assert.equal(response.status,503);
  assert.deepEqual(await response.json(),{service:"metadusk-identity-edge",status:"not_ready",backends:{dii:"ready",mts:"unavailable"}});
});
test("missing MTS binding fails closed without falling back to DII", async () => {
  let diiCalled=false;
  const env={DII_BACKEND:{fetch:async()=>{diiCalled=true;return new Response("wrong");}}};
  const response=await worker.fetch(new Request("https://identity.example/mts/health/live"),env);
  assert.equal(response.status,503);
  assert.equal(diiCalled,false);
});


test("shared-host AWS workload token requests preserve the Cloudflare Access assertion for DII validation", async () => {
  let observed;
  const assertion = "synthetic.cloudflare.access.assertion";
  const env = { DII_BACKEND: { fetch: async request => {
    observed = request;
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
  } } };
  const request = new Request("https://metadusk-identity.metadusk.workers.dev/aws-email-oidc/token", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "cf-access-jwt-assertion": assertion,
    },
    body: JSON.stringify({ grant_type: "client_credentials" }),
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 200);
  assert.equal(new URL(observed.url).origin, "http://metadusk-dii-backend.internal");
  assert.equal(new URL(observed.url).pathname, "/aws-email-oidc/token");
  assert.equal(observed.headers.get("cf-access-jwt-assertion"), assertion);
  assert.equal(observed.headers.get("cache-control"), "no-store");
});


test("DII MAS state-authority requests use only the dedicated shared-worker service binding", async () => {
  let observed;
  let diiCalled = false;
  let mtsCalled = false;
  const token = "synthetic-state-authority-service-token";
  const env = {
    DII_BACKEND: { fetch: async () => { diiCalled = true; return new Response("wrong DII backend"); } },
    MTS_BACKEND: { fetch: async () => { mtsCalled = true; return new Response("wrong MTS backend"); } },
    DII_STATE_AUTHORITY: { fetch: async request => {
      observed = request;
      return Response.json({ ok: true, result: { consumed: true } }, { status: 200 });
    } },
  };
  const response = await worker.fetch(new Request("https://identity.example/internal/dii-state-authority/v1/dii/portable-identity/consumeMasServiceNonce", {
    method: "POST",
    headers: {
      authorization: "Bearer " + token,
      cookie: "__Host-mdi_session=must-not-cross",
      "content-type": "application/json",
    },
    body: JSON.stringify({ tenantId: "dii.mas.service", nonce: "synthetic-nonce" }),
  }), env);
  assert.equal(response.status, 200);
  assert.equal(new URL(observed.url).origin, "http://metadusk-dii-state-authority.internal");
  assert.equal(new URL(observed.url).pathname, "/v1/dii/portable-identity/consumeMasServiceNonce");
  assert.equal(observed.headers.get("authorization"), "Bearer " + token);
  assert.equal(observed.headers.has("cookie"), false);
  assert.equal(diiCalled, false);
  assert.equal(mtsCalled, false);
  assert.deepEqual(await response.json(), { ok: true, result: { consumed: true } });
});

test("DII state-authority path fails closed when its dedicated binding is absent", async () => {
  let diiCalled = false;
  const env = { DII_BACKEND: { fetch: async () => { diiCalled = true; return new Response("wrong fallback"); } } };
  const response = await worker.fetch(new Request("https://identity.example/internal/dii-state-authority/v1/dii/portable-identity/healthCheck", {
    method: "POST",
    headers: { authorization: "Bearer synthetic-token", "content-type": "application/json" },
    body: JSON.stringify({ tenantId: "dii.mas.service" }),
  }), env);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    service: "metadusk-identity-edge", status: "not_ready", reason: "dii_state_authority_binding_missing",
  });
  assert.equal(diiCalled, false);
});

test("DII state-authority route rejects non-POST and query-string requests", async () => {
  let called = false;
  const env = { DII_STATE_AUTHORITY: { fetch: async () => { called = true; return new Response("unexpected"); } } };
  for (const request of [
    new Request("https://identity.example/internal/dii-state-authority/v1/dii/portable-identity/healthCheck"),
    new Request("https://identity.example/internal/dii-state-authority/v1/dii/portable-identity/healthCheck?tenant=other", {
      method: "POST", headers: { "content-type": "application/json" }, body: "{}",
    }),
  ]) {
    const response = await worker.fetch(request, env);
    assert.equal(response.status, 404);
  }
  assert.equal(called, false);
});


test("read-only signer qualification GET is forwarded only through the dedicated state-authority binding", async () => {
  let observed;
  let diiCalled = false;
  let mtsCalled = false;
  const token = "synthetic-state-authority-service-token";
  const env = {
    DII_BACKEND: { fetch: async () => { diiCalled = true; return new Response("wrong backend"); } },
    MTS_BACKEND: { fetch: async () => { mtsCalled = true; return new Response("wrong backend"); } },
    DII_STATE_AUTHORITY: { fetch: async request => {
      observed = request;
      return Response.json({ ok: true, result: { status: "ready", signatureVerified: true } });
    } },
  };
  const response = await worker.fetch(new Request("https://identity.example/internal/dii-state-authority/internal/qualification/signer", {
    method: "GET",
    headers: { authorization: "Bearer " + token, cookie: "__Host-mdi_session=must-not-cross" },
  }), env);
  assert.equal(response.status, 200);
  assert.equal(new URL(observed.url).origin, "http://metadusk-dii-state-authority.internal");
  assert.equal(new URL(observed.url).pathname, "/internal/qualification/signer");
  assert.equal(observed.method, "GET");
  assert.equal(observed.headers.get("authorization"), "Bearer " + token);
  assert.equal(observed.headers.has("cookie"), false);
  assert.equal(diiCalled, false);
  assert.equal(mtsCalled, false);
  assert.deepEqual(await response.json(), { ok: true, result: { status: "ready", signatureVerified: true } });
});

test("read-only signer qualification cannot be invoked with POST or a query string", async () => {
  let called = false;
  const env = { DII_STATE_AUTHORITY: { fetch: async () => { called = true; return new Response("unexpected"); } } };
  for (const request of [
    new Request("https://identity.example/internal/dii-state-authority/internal/qualification/signer", { method: "POST", body: "{}" }),
    new Request("https://identity.example/internal/dii-state-authority/internal/qualification/signer?tenant=other"),
  ]) {
    const response = await worker.fetch(request, env);
    assert.equal(response.status, 404);
  }
  assert.equal(called, false);
});
