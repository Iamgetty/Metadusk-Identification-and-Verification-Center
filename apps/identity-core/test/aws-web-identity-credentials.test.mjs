import test from 'node:test';
import assert from 'node:assert/strict';
import { createAwsWebIdentityCredentialProvider } from '../src/aws-web-identity-credentials.mjs';

const expiration = new Date(Date.now() + 15 * 60 * 1000).toISOString();
const syntheticToken = 'synthetic-signed-dii-oidc-token'.padEnd(200, 'x');
const xml = subject => `<?xml version="1.0"?>
<AssumeRoleWithWebIdentityResponse>
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>${subject}</SubjectFromWebIdentityToken>
    <Credentials>
      <AccessKeyId>ASIAEXAMPLEACCESS</AccessKeyId>
      <SecretAccessKey>example-secret-value</SecretAccessKey>
      <SessionToken>example-session-token</SessionToken>
      <Expiration>${expiration}</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`;

test('DII web identity exchanges its dedicated subject for temporary STS credentials', async () => {
  let request;
  const provider = createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1',
    roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole',
    oidc: { issueIdentityKmsToken: () => syntheticToken },
    fetchImpl: async (url, options) => {
      request = { url: String(url), options };
      return new Response(xml('metadusk-dii-identity'), { status: 200 });
    },
  });
  const credentials = await provider();
  assert.equal(request.url, 'https://sts.eu-north-1.amazonaws.com/');
  assert.equal(request.options.method, 'POST');
  assert.equal(request.options.redirect, 'error');
  const form = new URLSearchParams(request.options.body);
  assert.equal(form.get('Action'), 'AssumeRoleWithWebIdentity');
  assert.equal(form.get('RoleArn'), 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole');
  assert.equal(form.get('WebIdentityToken'), syntheticToken);
  assert.equal(form.get('DurationSeconds'), '900');
  assert.equal(credentials.AccessKeyId, 'ASIAEXAMPLEACCESS');
  assert.equal(credentials.SecretAccessKey, 'example-secret-value');
  assert.equal(credentials.Token, 'example-session-token');
});

test('DII web identity uses only the fixed internal STS proxy when configured', async () => {
  let url;
  const provider = createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1',
    roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole',
    oidc: { issueIdentityKmsToken: () => syntheticToken },
    stsEndpoint: 'http://dii-db-egress:8443/sts/AssumeRoleWithWebIdentity',
    fetchImpl: async (target) => { url = String(target); return new Response(xml('metadusk-dii-identity'), { status: 200 }); },
  });
  await provider();
  assert.equal(url, 'http://dii-db-egress:8443/sts/AssumeRoleWithWebIdentity');
  assert.throws(() => createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1', roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole',
    oidc: { issueIdentityKmsToken: () => syntheticToken },
    stsEndpoint: 'http://attacker.example/assume',
  }), /fixed internal DII egress proxy/);
});

test('DII web identity awaits an asynchronous KMS-backed token before calling STS', async () => {
  let observedToken;
  const provider = createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1',
    roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIIProductionKmsSigningRole',
    oidc: { issueIdentityKmsToken: async () => syntheticToken },
    stsEndpoint: 'http://dii-db-egress:8443/sts/AssumeRoleWithWebIdentity',
    fetchImpl: async (_url, options) => {
      observedToken = new URLSearchParams(options.body).get('WebIdentityToken');
      return new Response(xml('metadusk-dii-identity'), { status: 200 });
    },
  });
  await provider();
  assert.equal(observedToken, syntheticToken);
});

test('DII web identity refuses credentials for another subject', async () => {
  const provider = createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1',
    roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole',
    oidc: { issueIdentityKmsToken: () => syntheticToken },
    fetchImpl: async () => new Response(xml('metadusk-dii-email-relay'), { status: 200 }),
  });
  await assert.rejects(provider(), /credential response is invalid/);
});

test('DII web identity refuses credentials too close to expiry', async () => {
  const expiringXml = xml('metadusk-dii-identity').replace(
    expiration,
    new Date(Date.now() + 30000).toISOString(),
  );
  const provider = createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1',
    roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole',
    oidc: { issueIdentityKmsToken: () => syntheticToken },
    fetchImpl: async () => new Response(expiringXml, { status: 200 }),
  });
  await assert.rejects(provider(), /expired or too close to expiry/);
});

test('DII web identity refuses malformed role ARNs and failed STS exchanges', async () => {
  assert.throws(() => createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1', roleArn: 'not-an-arn', oidc: { issueIdentityKmsToken: () => 'x' },
  }), /role ARN is invalid/);
  const provider = createAwsWebIdentityCredentialProvider({
    region: 'eu-north-1',
    roleArn: 'arn:aws:iam::661406600284:role/MetaduskDIITradeMateKmsSignerRole',
    oidc: { issueIdentityKmsToken: () => syntheticToken },
    fetchImpl: async () => new Response('denied', { status: 403 }),
  });
  await assert.rejects(provider(), /credential exchange was rejected/);
});
