const required = (value, name) => {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(name + ' is required.');
  return value.trim();
};

function xmlValue(xml, name) {
  const match = new RegExp('<' + name + '>([^<]{1,4096})</' + name + '>').exec(xml);
  return match ? match[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'") : null;
}

/**
 * Exchanges a short-lived DII workload JWT for temporary AWS credentials.
 * The role trust policy must restrict the OIDC provider, audience and DII subject.
 */
export function createAwsWebIdentityCredentialProvider({ region, roleArn, oidc, fetchImpl = fetch, stsEndpoint } = {}) {
  const awsRegion = required(region, 'AWS region');
  const role = required(roleArn, 'DII KMS web identity role ARN');
  const endpoint = stsEndpoint ? required(stsEndpoint, 'DII STS proxy endpoint') : 'https://sts.' + awsRegion + '.amazonaws.com/';
  const endpointUrl = new URL(endpoint);
  const directEndpoint = 'https://sts.' + awsRegion + '.amazonaws.com/';
  const proxyEndpoint = endpointUrl.protocol === 'http:' && endpointUrl.hostname === 'dii-db-egress' &&
    endpointUrl.port === '8443' && endpointUrl.pathname === '/sts/AssumeRoleWithWebIdentity' &&
    !endpointUrl.username && !endpointUrl.password && !endpointUrl.search && !endpointUrl.hash;
  if (endpoint !== directEndpoint && !proxyEndpoint) {
    throw new TypeError('DII STS endpoint must be the regional AWS endpoint or the fixed internal DII egress proxy.');
  }
  if (!/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(role)) {
    throw new TypeError('DII KMS web identity role ARN is invalid.');
  }
  if (!oidc || typeof oidc.issueIdentityKmsToken !== 'function') {
    throw new TypeError('A DII workload OIDC token issuer is required.');
  }
  return async function getCredentials() {
    const token = await oidc.issueIdentityKmsToken();
    if (typeof token !== 'string' || token.length < 100 || token.length > 8192) {
      throw new Error('DII workload identity token is invalid.');
    }
    const form = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity',
      Version: '2011-06-15',
      RoleArn: role,
      RoleSessionName: 'metadusk-dii-kms-signer',
      DurationSeconds: '900',
      WebIdentityToken: token,
    });
    let response;
    try {
      response = await fetchImpl(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
        signal: AbortSignal.timeout(8000),
        redirect: 'error',
      });
    } catch {
      throw new Error('AWS DII workload credential exchange is unavailable.');
    }
    let xml;
    try { xml = await response.text(); }
    catch { throw new Error('AWS DII workload credential response is unavailable.'); }
    if (!response.ok || xml.length > 65536) {
      throw new Error('AWS DII workload credential exchange was rejected.');
    }
    const subject = xmlValue(xml, 'SubjectFromWebIdentityToken');
    const accessKeyId = xmlValue(xml, 'AccessKeyId');
    const secretAccessKey = xmlValue(xml, 'SecretAccessKey');
    const sessionToken = xmlValue(xml, 'SessionToken');
    const expiration = xmlValue(xml, 'Expiration');
    if (subject !== 'metadusk-dii-identity' || !accessKeyId || !secretAccessKey || !sessionToken || !expiration) {
      throw new Error('AWS DII workload credential response is invalid.');
    }
    const expiry = Date.parse(expiration);
    if (!Number.isFinite(expiry) || expiry <= Date.now() + 60000) {
      throw new Error('AWS DII workload credentials are expired or too close to expiry.');
    }
    return {
      AccessKeyId: accessKeyId,
      SecretAccessKey: secretAccessKey,
      Token: sessionToken,
      Expiration: expiration,
    };
  };
}
