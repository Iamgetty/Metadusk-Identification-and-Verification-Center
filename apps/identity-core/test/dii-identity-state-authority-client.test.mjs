import test from "node:test";
import assert from "node:assert/strict";
import {
  createDiiIdentityStateAuthorityClient,
  createEc2InstanceProfileCredentialsProvider,
  signExecuteApiRequest
} from "../src/dii-identity-state-authority-client.mjs";

const endpoint = new URL("https://vpce-0123456789abcdef0-abc.execute-api.eu-north-1.vpce.amazonaws.com/prod/v1/identity-state");
const apiId = "abc123def0";
const fixedDate = new Date("2026-12-17T22:00:00.000Z");
const credentials = Object.freeze({
  accessKeyId: "AKIDEXAMPLE12345678",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
  sessionToken: "example-session-token-value-1234567890",
  expiration: Date.parse("2026-12-18T00:00:00.000Z")
});

test("SigV4 signs the endpoint-specific host and API Gateway routing header", () => {
  const headers = signExecuteApiRequest({
    url: endpoint, apiId, region: "eu-north-1",
    body: JSON.stringify({ operation: "healthCheck" }),
    credentials, date: fixedDate
  });
  assert.match(headers.authorization, /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE12345678\/20261217\/eu-north-1\/execute-api\/aws4_request,/);
  assert.match(headers.authorization, /SignedHeaders=.*host.*x-amz-date.*x-apigw-api-id/);
  assert.equal(headers.host, endpoint.host);
  assert.equal(headers["x-apigw-api-id"], apiId);
  assert.equal(headers["x-amz-date"], "20261217T220000Z");
  assert.equal(headers["x-amz-security-token"], credentials.sessionToken);
});

test("state API client sends IAM-signed requests and returns the result envelope", async () => {
  let captured;
  const client = createDiiIdentityStateAuthorityClient({
    url: endpoint.toString(),
    apiId,
    credentialsProvider: async () => credentials,
    clock: () => fixedDate,
    fetchImpl: async (url, options) => {
      captured = { url: new URL(url), options };
      return new Response(JSON.stringify({ ok: true, result: { status: "ready", contractVersion: "1.0.0" } }), {
        status: 200, headers: { "content-type": "application/json", "content-length": "59" }
      });
    }
  });
  assert.equal(client.contractVersion, "1.2.0");
  const result = await client.healthCheck();
  assert.equal(result.status, "ready");
  assert.equal(captured.url.hostname, endpoint.hostname);
  assert.equal(captured.options.method, "POST");
  assert.equal(captured.options.headers["x-apigw-api-id"], apiId);
  assert.ok(captured.options.headers.authorization.startsWith("AWS4-HMAC-SHA256 "));
  assert.equal(Object.hasOwn(captured.options.headers, "host"), false);
  assert.equal(JSON.parse(captured.options.body).operation, "healthCheck");
});

test("state API client surfaces sanitized conflict codes", async () => {
  const client = createDiiIdentityStateAuthorityClient({
    url: endpoint.toString(),
    apiId,
    credentialsProvider: async () => credentials,
    clock: () => fixedDate,
    fetchImpl: async () => new Response(JSON.stringify({
      ok: false, error: { code: "REGISTRATION_REFERENCE_CONFLICT" }
    }), { status: 409, headers: { "content-type": "application/json" } })
  });
  await assert.rejects(
    client.registerIdentity({ tenantId: "t1" }),
    error => error.statusCode === 409 && error.code === "REGISTRATION_REFERENCE_CONFLICT"
  );
});

test("EC2 credential provider uses IMDSv2 and caches the instance-profile credentials", async () => {
  const calls = [];
  const provider = createEc2InstanceProfileCredentialsProvider({
    clock: () => fixedDate.getTime(),
    fetchImpl: async (url, options) => {
      calls.push({ url: String(url), options });
      if (String(url).endsWith("/latest/api/token")) {
        return new Response("imds-token-0123456789", { status: 200 });
      }
      if (String(url).endsWith("/latest/meta-data/iam/security-credentials/")) {
        return new Response("MetaduskDIIProductionRuntimeRole\n", { status: 200 });
      }
      return new Response(JSON.stringify({
        Code: "Success",
        AccessKeyId: credentials.accessKeyId,
        SecretAccessKey: credentials.secretAccessKey,
        Token: credentials.sessionToken,
        Expiration: "2026-12-18T00:00:00.000Z"
      }), { status: 200 });
    }
  });
  const first = await provider();
  const second = await provider();
  assert.equal(first.accessKeyId, credentials.accessKeyId);
  assert.equal(second.sessionToken, credentials.sessionToken);
  assert.equal(calls.length, 3);
  assert.equal(calls[0].options.method, "PUT");
  assert.equal(calls[1].options.headers["X-aws-ec2-metadata-token"], "imds-token-0123456789");
  assert.equal(calls[2].options.headers["X-aws-ec2-metadata-token"], "imds-token-0123456789");
});

test("EC2 credential provider rejects a mismatched instance profile role", async () => {
  const provider = createEc2InstanceProfileCredentialsProvider({
    clock: () => fixedDate.getTime(),
    fetchImpl: async url => String(url).endsWith("/latest/api/token")
      ? new Response("imds-token-0123456789", { status: 200 })
      : new Response("UnexpectedRole", { status: 200 })
  });
  await assert.rejects(provider(), error => error.code === "AWS_INSTANCE_PROFILE_ROLE_MISMATCH");
});

test("client rejects non-HTTPS or query-bearing API endpoints", () => {
  assert.throws(() => createDiiIdentityStateAuthorityClient({
    url: "http://example.test/prod/v1/identity-state",
    apiId
  }));
  assert.throws(() => createDiiIdentityStateAuthorityClient({
    url: "https://example.test/prod/v1/identity-state?x=1",
    apiId
  }));
});
