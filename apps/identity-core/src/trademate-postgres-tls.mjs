import { checkServerIdentity } from 'node:tls';

/**
 * PostgreSQL reaches RDS through a private TCP proxy whose DNS name differs
 * from the RDS certificate name. Keep CA verification enabled and validate
 * the presented certificate against the configured RDS endpoint, not the
 * internal proxy alias supplied as the PostgreSQL connection host.
 */
export function createTradeMatePostgresTlsOptions({ ca, servername } = {}) {
  const options = { rejectUnauthorized: true, ca };
  if (servername) {
    options.servername = servername;
    options.checkServerIdentity = (_proxyHostname, certificate) =>
      checkServerIdentity(servername, certificate);
  }
  return options;
}
