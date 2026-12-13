#!/usr/bin/env node
import process from "node:process";

export const DII_TUNNEL_ID = "47b5d02d-9106-4357-b6d2-5978cc84a4bb";
const API_BASE = "https://api.cloudflare.com/client/v4";

export function validateIssuerHostname(value) {
  const hostname = String(value ?? "").trim().toLowerCase();
  if (!hostname || hostname.length > 253 || hostname.includes("/") || hostname.includes(":")) {
    throw new Error("DII_ISSUER_HOSTNAME must be a valid hostname.");
  }
  if (hostname === "trademate.cfd" || hostname.endsWith(".trademate.cfd")) {
    throw new Error("A TradeMate hostname cannot be used as the general Metadusk DII issuer.");
  }
  const labels = hostname.split(".");
  if (labels.length < 2 || labels.some(label =>
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
  )) {
    throw new Error("DII_ISSUER_HOSTNAME must be a fully-qualified DNS hostname.");
  }
  return hostname;
}

export function buildDiiTunnelConfig(hostname) {
  const issuer = validateIssuerHostname(hostname);
  return {
    config: {
      ingress: [
        { hostname: issuer, service: "http://127.0.0.1:8788" },
        { service: "http_status:404" },
      ],
      "warp-routing": { enabled: false },
    },
  };
}

export function assertDedicatedTunnelConfig(current, desired) {
  const ingress = current?.config?.ingress;
  const catchAll = ingress?.at(-1);
  const isEmptyDedicatedConfig = Array.isArray(ingress) && ingress.length === 1 &&
    catchAll?.service === "http_status:404" &&
    !Object.hasOwn(catchAll, "hostname");
  const isAlreadyConfigured = Array.isArray(ingress) && ingress.length === 2 &&
    ingress[0]?.hostname === desired.config.ingress[0].hostname &&
    ingress[0]?.service === "http://127.0.0.1:8788" &&
    catchAll?.service === "http_status:404" &&
    !Object.hasOwn(catchAll, "hostname");
  if (!isEmptyDedicatedConfig && !isAlreadyConfigured) {
    throw new Error("Dedicated DII tunnel has unexpected ingress; refusing to overwrite it.");
  }
  if (current?.config?.["warp-routing"]?.enabled === true) {
    throw new Error("Dedicated DII tunnel has WARP routing enabled; refusing configuration change.");
  }
  return desired;
}

async function request(path, token, method = "GET", body) {
  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || payload.success !== true) {
    throw new Error(`Cloudflare API request failed (HTTP ${response.status}); response details withheld.`);
  }
  return payload.result;
}

export async function configureDiiTunnel({
  hostname,
  accountId,
  apiToken,
  apply = false,
  approved = false,
}) {
  const desired = buildDiiTunnelConfig(hostname);
  if (!accountId || !apiToken) throw new Error("Cloudflare account ID and API token are required.");
  const path = `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel/${DII_TUNNEL_ID}/configurations`;
  const current = await request(path, apiToken);
  assertDedicatedTunnelConfig(current, desired);
  if (!apply) return { mode: "check", hostname: desired.config.ingress[0].hostname };
  if (!approved) throw new Error("Apply requires DII_TUNNEL_CONFIG_APPROVED=true.");
  await request(path, apiToken, "PUT", desired);
  return { mode: "applied", hostname: desired.config.ingress[0].hostname };
}

async function main() {
  const mode = process.argv[2] ?? "--check";
  if (process.argv.length > 3 || !["--check", "--apply"].includes(mode)) {
    throw new Error("Usage: configure-dii-tunnel-ingress.mjs [--check|--apply]");
  }
  const result = await configureDiiTunnel({
    hostname: process.env.DII_ISSUER_HOSTNAME,
    accountId: process.env.CLOUDFLARE_ACCOUNT_ID,
    apiToken: process.env.CLOUDFLARE_API_TOKEN,
    apply: mode === "--apply",
    approved: process.env.DII_TUNNEL_CONFIG_APPROVED === "true",
  });
  console.log(`Dedicated DII tunnel ${result.mode} validated for ${result.hostname}.`);
  if (result.mode === "check") console.log("No Cloudflare configuration was changed.");
}

if (process.argv[1] && new URL(import.meta.url).pathname === process.argv[1]) {
  main().catch(error => {
    console.error(`DII tunnel configuration: ${error.message}`);
    process.exitCode = 1;
  });
}
