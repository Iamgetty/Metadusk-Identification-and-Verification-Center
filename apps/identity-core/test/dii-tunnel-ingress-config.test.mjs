import test from "node:test";
import assert from "node:assert/strict";
import {
  buildDiiTunnelConfig,
  validateIssuerHostname,
  DII_TUNNEL_ID,
} from "../deploy/scripts/configure-dii-tunnel-ingress.mjs";

test("validates and normalizes a dedicated Metadusk issuer hostname", () => {
  assert.equal(validateIssuerHostname("Identity.Metadusk.example"), "identity.metadusk.example");
});

test("rejects missing, malformed, and TradeMate issuer hostnames", () => {
  for (const value of ["", "localhost", "https://identity.example", "identity.example/path", "dii.trademate.cfd"]) {
    assert.throws(() => validateIssuerHostname(value));
  }
});

test("builds ingress only for the dedicated DII origin and preserves a final 404", () => {
  const result = buildDiiTunnelConfig("identity.metadusk.example");
  assert.deepEqual(result.config.ingress, [
    { hostname: "identity.metadusk.example", service: "http://127.0.0.1:8788" },
    { service: "http_status:404" },
  ]);
  assert.equal(result.config["warp-routing"].enabled, false);
  assert.equal(DII_TUNNEL_ID, "47b5d02d-9106-4357-b6d2-5978cc84a4bb");
});
