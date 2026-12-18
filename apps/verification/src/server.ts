import { createServer as createNodeServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { readFile } from 'node:fs/promises';
import { constants as fsConstants, closeSync, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { CreateVerificationRequest } from './contracts.js';
import { readBearerToken, BearerTokenError } from './bearer-token.js';
import { OidcTokenValidator, OidcTokenInfrastructureError, OidcTokenValidationError, type ValidatedOidcIdentity } from './oidc-token-validation.js';
import { authorizeStatelessVerification, StatelessAuthorizationError } from './stateless-authorization.js';
import { requiredScopeForProduct } from './scope-catalogue.js';
import { executeStatelessVerification } from './stateless-verification.js';
import { VerificationRequestValidationError, isVerificationKindSupportedByProduct } from './request-validation.js';
import { EvidenceParserUnavailableError, isTrustedParserSocket } from './evidence-validation-process.js';
import { CoverageUnavailableError, isCoverageReviewCurrent, validateCoverageRegistry, type ApprovedProviderAdapter, type CountryCoverageRegistry } from './country-coverage.js';
import { loadVerificationRuntimeFromEnv } from './runtime-config.js';
import { clearSensitiveMemory } from './sensitive-memory.js';
import { AsyncCallbackUnavailableError, AsyncVerificationStateUnavailableError, ProviderExecutionError } from './provider-execution.js';
import { ProviderEvidenceValidationError, type ProviderAdapter } from './provider-adapter.js';
import { StatelessTenantRateLimiter } from './stateless-rate-limiter.js';
import { StatelessTenantConcurrencyLimiter } from './stateless-concurrency-limiter.js';
import type { NativeVerificationStage } from './native-verification-pipeline.js';
import { assertProductionEngineQualifications, type EngineQualificationRecord } from './engine-qualification.js';
import { getPublicProductCapability } from './product-capabilities.js';
import { loadSmileIdConfiguration, type SmileIdConfiguration } from './smile-id-auth.js';
import { CustomerCallbackDeliveryError, relayProviderCallback } from './provider-callback-relay.js';
import type { TenantCallbackRegistry } from './tenant-callback-configuration.js';
import { assertPersonaWorkflowCountryCohortQualified, loadAsyncProviderRuntimeFromEnv, loadPersonaWorkflowAdaptersFromEnv, loadPersonaWorkflowSecretsFromEnv } from './async-provider-runtime.js';
import { readPersonaVerificationId } from './persona-verification-id.js';
import { loadSmileIdIdTypeRegistry } from './smile-id-id-types.js';
import { loadCustomerSourceResolverRuntimeFromEnv } from './customer-source-resolver-config.js';
import { PinnedHttpsResolverTransport } from './pinned-https-resolver-transport.js';
import { createSmileIdBasicKycAdapter } from './smile-id-basic-kyc-adapter.js';
import { createMtsShutdown } from './shutdown.js';

const API_VERSION = 'v1';
// Bounded headroom for base64 passport SOD/data groups plus ordinary document evidence.
const MAX_REQUEST_BYTES = 26 * 1024 * 1024;
const MAX_PROVIDER_CALLBACK_BYTES = 64 * 1024;
const MAX_ACTIVE_PROVIDER_CALLBACKS = 8;
let activeProviderCallbacks = 0;
const CATALOG_URL = new URL('../../../packages/verification-cli/catalog/products.json', import.meta.url);

interface CatalogueRelease { version: string; status: string }
interface CatalogueProduct { id: string; name: string; description: string; versions: CatalogueRelease[] }
interface ProductCatalogue { schemaVersion: number; products: CatalogueProduct[] }

export interface ProviderCallbackRelayRuntime {
  configuration: Pick<SmileIdConfiguration, 'partnerId' | 'apiKey'>;
  encryptionKey: Uint8Array;
  /** MTS-owned public HTTPS origin used only when an async adapter submits a job. */
  mtsCallbackBaseUrl?: string;
  /** Exact MTS-owned callback host allowlist; never supplied by a customer request. */
  allowedMtsCallbackHosts?: readonly string[];
  /** Test-only transport injection; production uses DNS-pinned HTTPS. */
  fetcher?: typeof fetch;
}

export interface VerificationServerRuntime {
  oidcValidator: OidcTokenValidator;
  coverageRegistry: CountryCoverageRegistry;
  providerAdapters: readonly (ApprovedProviderAdapter & ProviderAdapter)[];
  /** Optional native local engines; implementations must be vetted and no-retention. */
  nativeVerificationStages?: readonly NativeVerificationStage[];
  /** Owner/security-approved, independently evaluated engine records; mandatory when native engines run in production. */
  nativeEngineQualifications?: readonly EngineQualificationRecord[];
  /** Process-local controls only; no fleet-wide quota or replay-prevention guarantee. */
  abuseControlMode?: 'process-local-single-instance';
  /** Optional operator-injected callback registrations keyed by validated tenant ID. */
  tenantCallbackRegistry?: TenantCallbackRegistry;
  /** Optional process-local in-flight limiter; it is never shared across processes. */
  concurrencyLimiter?: StatelessTenantConcurrencyLimiter;
}

let cachedCatalogue: ProductCatalogue | undefined;
function countReadyCoverageRoutes(runtime: VerificationServerRuntime | undefined, now = new Date()): number {
  if (!runtime || !Number.isFinite(now.getTime())) return 0;
  return runtime.coverageRegistry.entries.filter((entry) => {
    if (entry.status !== 'live' || Date.parse(entry.effectiveFrom) > now.getTime() ||
        !isCoverageReviewCurrent(entry.reviewedAt, now) ||
        !entry.supportedSubjectTypes.length || !entry.assuranceLevels.length ||
        !entry.approvals.legal || !entry.approvals.providerContract || !entry.approvals.security ||
        !entry.approvals.operations || !entry.approvals.privacyAndTransfer) return false;
    return entry.approvedAdapterKeys.some((key) => runtime.providerAdapters.some((adapter) =>
      adapter.adapterKey === key && adapter.status === 'enabled' &&
      adapter.countryCodes.includes(entry.countryCode) && adapter.productIds.includes(entry.productId) &&
      entry.assuranceLevels.some(level => adapter.assuranceLevels.includes(level)) &&
      adapter.capabilities.countryCodes.includes(entry.countryCode) &&
      adapter.capabilities.verificationKinds.some((kind) => isVerificationKindSupportedByProduct(entry.productId, kind))
    ));
  }).length;
}

async function loadCatalogue(): Promise<ProductCatalogue> {
  if (!cachedCatalogue) {
    const parsed = JSON.parse(await readFile(fileURLToPath(CATALOG_URL), 'utf8')) as ProductCatalogue;
    if (parsed.schemaVersion !== 1 || !Array.isArray(parsed.products)) throw new Error('Product catalogue schema is invalid.');
    cachedCatalogue = parsed;
  }
  return cachedCatalogue;
}

function sendJson(response: ServerResponse, status: number, body: unknown, headOnly = false): void {
  const payload = JSON.stringify(body);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-length': Buffer.byteLength(payload),
  });
  response.end(headOnly ? undefined : payload);
}

function closeRejectedRequest(request: IncomingMessage, response: ServerResponse): void {
  // Do not drain rejected uploads: an unauthenticated or disabled endpoint must
  // not spend unbounded bandwidth/time consuming an attacker-controlled body.
  // Flush the small error response, then close the connection instead of
  // allowing the unread request body to be reused on a keep-alive socket.
  response.setHeader('connection', 'close');
  response.once('finish', () => {
    if (!request.destroyed) request.destroy();
  });
}

function sendError(response: ServerResponse, status: number, code: string, message: string, id: string): void {
  sendJson(response, status, { error: { code, message, requestId: id } });
}

function loadCallbackStateKeyFromEnv(env: NodeJS.ProcessEnv = process.env): Buffer | undefined {
  const path = env.METADUSK_CALLBACK_STATE_KEY_FILE;
  if (path === undefined) return undefined;
  if (!isAbsolute(path) || path.length > 4096 || path.includes(String.fromCharCode(0))) {
    throw new Error('METADUSK_CALLBACK_STATE_KEY_FILE must be an absolute path.');
  }
  let descriptor: number | undefined;
  let bytes: Buffer | undefined;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const metadata = fstatSync(descriptor);
    const processUid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    if (!metadata.isFile() || metadata.size !== 44 || !([0o400, 0o600].includes(metadata.mode & 0o777)) ||
        (processUid !== undefined && metadata.uid !== processUid)) {
      throw new Error('The callback-state key file permissions or metadata are invalid.');
    }
    bytes = readFileSync(descriptor);
    const text = bytes.toString('utf8');
    const key = Buffer.from(text, 'base64');
    if (bytes.length !== 44 || key.length !== 32 || key.toString('base64') !== text) {
      key.fill(0);
      throw new Error('The callback-state key file must contain canonical base64 for a 32-byte key.');
    }
    return key;
  } finally {
    bytes?.fill(0);
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function loadVerificationIdKeyFromEnv(env: NodeJS.ProcessEnv = process.env): Buffer | undefined {
  const path = env.METADUSK_VERIFICATION_ID_KEY_FILE;
  if (path === undefined) return undefined;
  if (!isAbsolute(path) || path.length > 4096 || path.includes(String.fromCharCode(0))) {
    throw new Error('METADUSK_VERIFICATION_ID_KEY_FILE must be an absolute path.');
  }
  let descriptor: number | undefined;
  let bytes: Buffer | undefined;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const metadata = fstatSync(descriptor);
    const processUid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    if (!metadata.isFile() || metadata.size !== 44 || !([0o400, 0o600].includes(metadata.mode & 0o777)) ||
        (processUid !== undefined && metadata.uid !== processUid)) {
      throw new Error('The verification-ID key file permissions or metadata are invalid.');
    }
    bytes = readFileSync(descriptor);
    const text = bytes.toString('utf8');
    const key = Buffer.from(text, 'base64');
    if (bytes.length !== 44 || key.length !== 32 || key.toString('base64') !== text) {
      key.fill(0);
      throw new Error('The verification-ID key file must contain canonical base64 for a 32-byte key.');
    }
    return key;
  } finally {
    bytes?.fill(0);
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

async function parserSocketReadiness(): Promise<'ok' | 'not_configured' | 'unavailable'> {
  const socketPath = process.env.METADUSK_PARSER_SOCKET;
  if (typeof socketPath !== 'string' || !socketPath.startsWith('/') ||
      socketPath.length === 0 || Buffer.byteLength(socketPath) > 107 ||
      socketPath.trim() !== socketPath || socketPath.includes(String.fromCharCode(0))) {
    return 'not_configured';
  }
  return isTrustedParserSocket(socketPath) ? 'ok' : 'unavailable';
}

function requestId(): string { return crypto.randomUUID(); }

class RequestBodyTooLargeError extends Error {}
class InvalidRequestBodyError extends Error {}

async function readJsonBody(request: IncomingMessage, maxBytes = MAX_REQUEST_BYTES): Promise<unknown> {
  const contentType = request.headers['content-type'];
  if (typeof contentType !== 'string' || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(contentType)) {
    throw new InvalidRequestBodyError();
  }
  const contentLength = request.headers['content-length'];
  if (contentLength !== undefined && (!/^\d+$/.test(contentLength) || Number(contentLength) > maxBytes)) {
    throw new RequestBodyTooLargeError();
  }

  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const chunk of request) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buffer.length;
      if (total > maxBytes) {
        buffer.fill(0);
        throw new RequestBodyTooLargeError();
      }
      chunks.push(buffer);
    }
    if (total === 0) throw new InvalidRequestBodyError();
    const body = Buffer.concat(chunks, total);
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)) as unknown;
    } catch {
      throw new InvalidRequestBodyError();
    } finally {
      body.fill(0);
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function clearSensitiveRequest(value: unknown): void {
  clearSensitiveMemory(value);
}

async function createVerification(
  request: IncomingMessage,
  response: ServerResponse,
  runtime: VerificationServerRuntime | undefined,
  productId: string,
  id: string,
  rateLimiter: StatelessTenantRateLimiter,
  concurrencyLimiter: StatelessTenantConcurrencyLimiter,
  productionNoPersistence: boolean,
  callbackRelay?: ProviderCallbackRelayRuntime,
  verificationIdEncryptionKey?: Uint8Array,
  shutdownSignal?: AbortSignal,
): Promise<void> {
  // Strict no-persistence decision: production verification stays disabled,
  // whether or not runtime configuration or a test-only shared-control object exists.
  // Process-local limits cannot provide fleet-wide quotas or durable replay prevention.
  if (productionNoPersistence) {
    closeRejectedRequest(request, response);
    sendError(response, 503, 'verification_disabled_by_no_persistence_policy', 'Production verification is disabled under the strict no-persistence release policy.', id);
    return;
  }

  if (!runtime) {
    closeRejectedRequest(request, response);
    sendError(response, 503, 'verification_unavailable', 'Verification is not configured for this service instance.', id);
    return;
  }

  let identity: ValidatedOidcIdentity | undefined;
  let authorization: ReturnType<typeof authorizeStatelessVerification> | undefined;
  let tenantId: string | undefined;
  try {
    const validatedIdentity = await runtime.oidcValidator.validate(readBearerToken(request));
    // Copy only the claims this authorization path consumes so clearing this
    // request-owned object cannot mutate an injected validator's shared state.
    identity = {
      issuer: validatedIdentity.issuer,
      subject: validatedIdentity.subject,
      audience: validatedIdentity.audience,
      issuedAt: validatedIdentity.issuedAt,
      expiresAt: validatedIdentity.expiresAt,
      ...(validatedIdentity.tenantId === undefined ? {} : { tenantId: validatedIdentity.tenantId }),
      ...(validatedIdentity.productIds === undefined ? {} : { productIds: [...validatedIdentity.productIds] }),
      ...(validatedIdentity.scopes === undefined ? {} : { scopes: [...validatedIdentity.scopes] }),
    };
    if (runtime.oidcValidator instanceof OidcTokenValidator) clearSensitiveMemory(validatedIdentity);
    authorization = authorizeStatelessVerification(identity, productId, requiredScopeForProduct(productId));
    tenantId = authorization.tenantId;
  } catch (error) {
    if (error instanceof OidcTokenInfrastructureError) {
      closeRejectedRequest(request, response);
      sendError(response, 503, 'authentication_unavailable', 'The authorization service is temporarily unavailable.', id);
      return;
    }
    if (error instanceof OidcTokenValidationError || error instanceof BearerTokenError) {
      closeRejectedRequest(request, response);
      response.setHeader('www-authenticate', 'Bearer realm="metadusk-identity"');
      sendError(response, 401, 'unauthorized', 'A valid bearer token is required.', id);
      return;
    }
    if (error instanceof StatelessAuthorizationError) {
      closeRejectedRequest(request, response);
      sendError(response, 403, 'forbidden', 'The token is not authorized for this product or operation.', id);
      return;
    }
    throw error;
  } finally {
    if (identity) clearSensitiveMemory(identity);
    if (authorization) clearSensitiveMemory(authorization);
  }

  if (!tenantId) throw new Error('Validated tenant context is unavailable.');

  const rateLimit = rateLimiter.consume(tenantId);
  if (!rateLimit.allowed) {
    response.setHeader('retry-after', String(rateLimit.retryAfterSeconds));
    closeRejectedRequest(request, response);
    sendError(response, 429, 'rate_limit_exceeded', 'The tenant request limit has been reached. Retry after the indicated interval.', id);
    return;
  }

  const releaseConcurrency = concurrencyLimiter.acquire(tenantId);
  if (!releaseConcurrency) {
    response.setHeader('retry-after', '1');
    closeRejectedRequest(request, response);
    sendError(response, 429, 'concurrency_limit_exceeded', 'The tenant or service concurrency limit has been reached. Retry shortly.', id);
    return;
  }

  const abortController = new AbortController();
  const operationSignal = shutdownSignal ? AbortSignal.any([abortController.signal, shutdownSignal]) : abortController.signal;
  const abortOnRequest = () => abortController.abort();
  const abortOnResponseClose = () => { if (!response.writableEnded) abortController.abort(); };
  request.once('aborted', abortOnRequest);
  response.once('close', abortOnResponseClose);
  if (request.aborted || response.destroyed) abortController.abort();

  try {
  let body: unknown;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    if (error instanceof RequestBodyTooLargeError) {
      closeRejectedRequest(request, response);
      sendError(response, 413, 'request_too_large', 'The verification request exceeds the permitted size.', id);
      return;
    }
    if (error instanceof InvalidRequestBodyError) {
      closeRejectedRequest(request, response);
      sendError(response, 400, 'invalid_request', 'A valid JSON request with application/json content type is required.', id);
      return;
    }
    throw error;
  }

  try {
    const result = await executeStatelessVerification({
      tenantId,
      productId,
      request: body as CreateVerificationRequest,
      registry: runtime.coverageRegistry,
      adapters: runtime.providerAdapters,
      ...(runtime.nativeVerificationStages ? { nativeVerificationStages: runtime.nativeVerificationStages } : {}),
      ...(runtime.nativeEngineQualifications ? { nativeEngineQualifications: runtime.nativeEngineQualifications } : {}),
      ...(verificationIdEncryptionKey ? { asyncVerificationIdEncryption: {
        stateEncryptionKey: verificationIdEncryptionKey,
        expiresAt: Date.now() + 24 * 60 * 60 * 1000,
      } } : {}),
      ...(callbackRelay?.mtsCallbackBaseUrl && callbackRelay.allowedMtsCallbackHosts?.length && runtime.tenantCallbackRegistry ? {
        asyncCallback: {
          stateEncryptionKey: callbackRelay.encryptionKey,
          mtsCallbackBaseUrl: callbackRelay.mtsCallbackBaseUrl,
          allowedMtsCallbackHosts: callbackRelay.allowedMtsCallbackHosts,
          tenantCallbackRegistry: runtime.tenantCallbackRegistry,
          expiresAt: Date.now() + 24 * 60 * 60 * 1000,
        },
      } : {}),
      signal: operationSignal,
    });
    sendJson(response, result.status === 'accepted' ? 202 : 200,
      { apiVersion: API_VERSION, verification: result, requestId: id });
  } catch (error) {
    if (error instanceof EvidenceParserUnavailableError) {
      sendError(response, 503, 'evidence_validation_unavailable', error.message, id);
      return;
    }
    if (error instanceof VerificationRequestValidationError) {
      sendError(response, 400, 'invalid_verification_request', error.message, id);
      return;
    }
    if (error instanceof CoverageUnavailableError) {
      sendError(response, 422, 'coverage_unavailable', 'The requested verification capability is not currently available.', id);
      return;
    }
    if (error instanceof ProviderEvidenceValidationError) {
      sendError(response, 400, 'invalid_evidence', error.message, id);
      return;
    }
    if (error instanceof AsyncVerificationStateUnavailableError) {
      sendError(response, 503, 'async_verification_unavailable', 'Asynchronous verification is not configured for this service instance.', id);
      return;
    }
    if (error instanceof AsyncCallbackUnavailableError) {
      sendError(response, 503, 'async_callback_unavailable', 'Asynchronous verification is not configured for this service instance.', id);
      return;
    }
    if (error instanceof ProviderExecutionError) {
      sendError(response, 502, 'provider_unavailable', 'The verification provider could not complete this check.', id);
      return;
    }
    throw error;
  } finally {
    clearSensitiveRequest(body);
  }
  } finally {
    request.removeListener('aborted', abortOnRequest);
    response.removeListener('close', abortOnResponseClose);
    releaseConcurrency();
  }
}

async function route(
  request: IncomingMessage,
  response: ServerResponse,
  runtime: VerificationServerRuntime | undefined,
  rateLimiter: StatelessTenantRateLimiter,
  concurrencyLimiter: StatelessTenantConcurrencyLimiter,
  productionNoPersistence: boolean,
  callbackRelay?: ProviderCallbackRelayRuntime,
  verificationIdEncryptionKey?: Uint8Array,
  shutdownSignal?: AbortSignal,
): Promise<void> {
  const id = requestId();
  if (shutdownSignal?.aborted) {
    closeRejectedRequest(request, response);
    sendError(response, 503, 'service_shutting_down', 'The service is shutting down.', id);
    return;
  }
  const method = request.method ?? 'GET';
  const url = new URL(request.url ?? '/', 'http://localhost');

  const providerCallbackMatch = /^\/internal\/callbacks\/([A-Za-z0-9_-]{40,8192})$/.exec(url.pathname);
  if (providerCallbackMatch) {
    if (method !== 'POST') {
      closeRejectedRequest(request, response);
      response.setHeader('allow', 'POST');
      sendJson(response, 405, { error: { code: 'method_not_allowed', message: 'Only POST is supported for callback delivery.', requestId: id } });
      return;
    }
    if (productionNoPersistence || !callbackRelay) {
      closeRejectedRequest(request, response);
      sendError(response, 503, 'callback_relay_unavailable', 'Callback delivery is not enabled for this service instance.', id);
      return;
    }
    if (activeProviderCallbacks >= MAX_ACTIVE_PROVIDER_CALLBACKS) {
      response.setHeader('retry-after', '1');
      closeRejectedRequest(request, response);
      sendError(response, 429, 'callback_capacity_reached', 'Callback delivery is temporarily busy.', id);
      return;
    }
    activeProviderCallbacks += 1;
    try {
      let body: unknown;
      try {
        body = await readJsonBody(request, MAX_PROVIDER_CALLBACK_BYTES);
      } catch (error) {
        closeRejectedRequest(request, response);
        const tooLarge = error instanceof RequestBodyTooLargeError;
        sendError(response, tooLarge ? 413 : 400, tooLarge ? 'callback_too_large' : 'invalid_callback',
          'The callback could not be accepted.', id);
        return;
      }
      const abortController = new AbortController();
      const callbackSignal = shutdownSignal ? AbortSignal.any([abortController.signal, shutdownSignal]) : abortController.signal;
      const abortOnRequest = () => abortController.abort();
      const abortOnResponseClose = () => { if (!response.writableEnded) abortController.abort(); };
      request.once('aborted', abortOnRequest);
      response.once('close', abortOnResponseClose);
      try {
        await relayProviderCallback(
          callbackRelay.configuration,
          callbackRelay.encryptionKey,
          providerCallbackMatch[1]!,
          body,
          { signal: callbackSignal, ...(callbackRelay.fetcher ? { fetcher: callbackRelay.fetcher } : {}) },
        );
        if (!response.destroyed) sendJson(response, 200, { status: 'accepted', requestId: id });
      } catch (error) {
        if (!response.destroyed) {
          if (error instanceof CustomerCallbackDeliveryError) {
            response.setHeader('retry-after', '5');
            sendError(response, 503, 'callback_delivery_unavailable', 'The notification destination is temporarily unavailable.', id);
          } else {
            sendError(response, 400, 'invalid_callback', 'The callback could not be accepted.', id);
          }
        }
      } finally {
        request.removeListener('aborted', abortOnRequest);
        response.removeListener('close', abortOnResponseClose);
        clearSensitiveRequest(body);
      }
    } finally {
      activeProviderCallbacks -= 1;
    }
    return;
  }

  const verificationMatch = /^\/v1\/products\/([a-z][a-z0-9-]{1,63})\/verifications$/.exec(url.pathname);
  if (verificationMatch) {
    if (method === 'POST') {
      await createVerification(request, response, runtime, verificationMatch[1]!, id, rateLimiter, concurrencyLimiter, productionNoPersistence, callbackRelay, verificationIdEncryptionKey, shutdownSignal);
      return;
    }
    closeRejectedRequest(request, response);
    response.setHeader('allow', 'POST');
    sendJson(response, 405, { error: { code: 'method_not_allowed', message: 'Only POST is supported for verification requests.', requestId: id } });
    return;
  }

  const personaVerificationMatch = /^\/v1\/verifications\/([A-Za-z0-9_-]{40,2048})$/.exec(url.pathname);
  if (personaVerificationMatch && (method === 'GET' || method === 'HEAD')) {
    const key = verificationIdEncryptionKey ?? callbackRelay?.encryptionKey;
    if (productionNoPersistence || !runtime || !key) {
      closeRejectedRequest(request, response);
      sendError(response, 503, 'verification_polling_unavailable', 'Verification polling is not configured for this service instance.', id);
      return;
    }
    let tenantId: string | undefined;
    let identity: ValidatedOidcIdentity | undefined;
    let authorization: ReturnType<typeof authorizeStatelessVerification> | undefined;
    try {
      const validatedIdentity = await runtime.oidcValidator.validate(readBearerToken(request));
      identity = {
        issuer: validatedIdentity.issuer,
        subject: validatedIdentity.subject,
        audience: validatedIdentity.audience,
        issuedAt: validatedIdentity.issuedAt,
        expiresAt: validatedIdentity.expiresAt,
        ...(validatedIdentity.tenantId === undefined ? {} : { tenantId: validatedIdentity.tenantId }),
        ...(validatedIdentity.productIds === undefined ? {} : { productIds: [...validatedIdentity.productIds] }),
        ...(validatedIdentity.scopes === undefined ? {} : { scopes: [...validatedIdentity.scopes] }),
      };
      if (runtime.oidcValidator instanceof OidcTokenValidator) clearSensitiveMemory(validatedIdentity);
      authorization = authorizeStatelessVerification(identity, 'kyc', requiredScopeForProduct('kyc'));
      tenantId = authorization.tenantId;
    } catch {
      closeRejectedRequest(request, response);
      response.setHeader('www-authenticate', 'Bearer realm="metadusk-identity"');
      sendError(response, 401, 'unauthorized', 'A valid tenant bearer token is required.', id);
      return;
    } finally {
      if (identity) clearSensitiveMemory(identity);
      if (authorization) clearSensitiveMemory(authorization);
    }
    if (!tenantId) throw new Error('Validated tenant context is unavailable.');
    const rateLimit = rateLimiter.consume(tenantId);
    if (!rateLimit.allowed) {
      response.setHeader('retry-after', String(rateLimit.retryAfterSeconds));
      closeRejectedRequest(request, response);
      sendError(response, 429, 'rate_limit_exceeded', 'The tenant request limit has been reached. Retry after the indicated interval.', id);
      return;
    }
    const releaseConcurrency = concurrencyLimiter.acquire(tenantId);
    if (!releaseConcurrency) {
      response.setHeader('retry-after', '1');
      closeRejectedRequest(request, response);
      sendError(response, 429, 'concurrency_limit_exceeded', 'The tenant or service concurrency limit has been reached. Retry shortly.', id);
      return;
    }
    try {
      const state = readPersonaVerificationId(key, personaVerificationMatch[1]!, tenantId);
      const adapter = runtime.providerAdapters.find(candidate => candidate.adapterKey === state.adapterKey);
      if (!adapter || typeof adapter.pollAsync !== 'function') throw new Error('poll unavailable');
      const controller = new AbortController();
      const pollingSignal = shutdownSignal ? AbortSignal.any([controller.signal, shutdownSignal]) : controller.signal;
      const abortOnRequest = () => controller.abort();
      const abortOnResponseClose = () => { if (!response.writableEnded) controller.abort(); };
      request.once('aborted', abortOnRequest);
      response.once('close', abortOnResponseClose);
      try {
        const result = await adapter.pollAsync(state.workflowRunId, pollingSignal, state.inquiryReferenceId);
        const verification = {
          id: personaVerificationMatch[1]!,
          status: result.status,
          ...(result.status === 'completed' ? { outcome: result.outcome ?? 'not_verified' as const } : {}),
        };
        sendJson(response, 200, { apiVersion: API_VERSION, verification, requestId: id }, method === 'HEAD');
      } finally {
        request.removeListener('aborted', abortOnRequest);
        response.removeListener('close', abortOnResponseClose);
      }
    } catch {
      closeRejectedRequest(request, response);
      sendError(response, 404, 'verification_not_found', 'The verification ID is invalid, expired, unavailable or not owned by this tenant.', id);
    } finally {
      releaseConcurrency();
    }
    return;
  }

  if (method !== 'GET' && method !== 'HEAD') {
    closeRejectedRequest(request, response);
    response.setHeader('allow', 'GET, HEAD');
    sendJson(response, 405, { error: { code: 'method_not_allowed', message: 'Only read-only catalogue, health, and configured verification endpoints are available.', requestId: id } });
    return;
  }

  if (url.pathname === '/health/parser-ready') {
    const parserSocket = await parserSocketReadiness();
    const ready = parserSocket === 'ok';
    sendJson(response, ready ? 200 : 503, {
      status: ready ? 'ready' : 'not_ready',
      checks: { parserSocket },
      requestId: id,
    }, method === 'HEAD');
    return;
  }
  if (url.pathname === '/health/live') {
    sendJson(response, 200, { status: 'ok', service: 'metadusk-identity', requestId: id }, method === 'HEAD');
    return;
  }
  if (url.pathname === '/health/ready') {
    let catalogueReady = true;
    try { await loadCatalogue(); }
    catch { catalogueReady = false; }
    const parserSocket = await parserSocketReadiness();
    // Non-production instances may use the bounded child-process parser.
    // Production must have the isolated, permission-restricted AF_UNIX socket.
    const parserReady = process.env.NODE_ENV !== 'production' || parserSocket === 'ok';
    const ready = catalogueReady && parserReady;
    sendJson(response, ready ? 200 : 503, {
      status: ready ? 'ready' : 'not_ready',
      checks: {
        productCatalogue: catalogueReady ? 'ok' : 'unavailable',
        parserIsolation: process.env.NODE_ENV === 'production' ? parserSocket : 'non_production_child_allowed',
      },
      verificationRuntime: runtime ? 'configured' : 'disabled',
      requestId: id,
    }, method === 'HEAD');
    return;
  }
  if (url.pathname === '/health/verification-ready') {
    const liveRoutes = countReadyCoverageRoutes(runtime);
    const ready = !productionNoPersistence && Boolean(runtime && liveRoutes > 0);
    sendJson(response, ready ? 200 : 503, {
      status: ready ? 'ready' : 'not_ready',
      checks: {
        runtime: runtime ? 'configured' : 'disabled',
        approvedLiveRoutes: liveRoutes,
        releasePolicy: productionNoPersistence ? 'blocked_no_persistence' : 'not_applicable',
      },
      requestId: id,
    }, method === 'HEAD');
    return;
  }
  if (url.pathname === '/v1/products') {
    try {
      const catalogue = await loadCatalogue();
      sendJson(response, 200, {
        apiVersion: API_VERSION,
        products: catalogue.products.map(({ id: productId, name, description, versions }) => ({
          id: productId, name, description,
          versions: versions.map(({ version, status }) => ({ version, status })),
        })),
        requestId: id,
      }, method === 'HEAD');
    } catch {
      sendJson(response, 503, { error: { code: 'catalogue_unavailable', message: 'Product catalogue is temporarily unavailable.', requestId: id } }, method === 'HEAD');
    }
    return;
  }

  const capabilityMatch = /^\/v1\/products\/([a-z][a-z0-9-]*)\/capabilities$/.exec(url.pathname);
  if (capabilityMatch) {
    try {
      const catalogue = await loadCatalogue();
      const product = catalogue.products.find((item) => item.id === capabilityMatch[1]);
      if (!product) {
        sendJson(response, 404, { error: { code: 'product_not_found', message: 'The requested product does not exist.', requestId: id } }, method === 'HEAD');
        return;
      }
      const capability = getPublicProductCapability(product.id);
      if (!capability) {
        sendJson(response, 503, { error: { code: 'capability_registry_incomplete', message: 'Product capability information is temporarily unavailable.', requestId: id } }, method === 'HEAD');
        return;
      }
      sendJson(response, 200, {
        apiVersion: API_VERSION,
        product: product.id,
        name: product.name,
        capability,
        requestId: id,
      }, method === 'HEAD');
    } catch {
      sendJson(response, 503, { error: { code: 'catalogue_unavailable', message: 'Product capability information is temporarily unavailable.', requestId: id } }, method === 'HEAD');
    }
    return;
  }

  const versionMatch = /^\/v1\/products\/([a-z][a-z0-9-]*)\/versions$/.exec(url.pathname);
  if (versionMatch) {
    try {
      const catalogue = await loadCatalogue();
      const product = catalogue.products.find((item) => item.id === versionMatch[1]);
      if (!product) {
        sendJson(response, 404, { error: { code: 'product_not_found', message: 'The requested product does not exist.', requestId: id } }, method === 'HEAD');
        return;
      }
      sendJson(response, 200, { apiVersion: API_VERSION, product: product.id, versions: product.versions, requestId: id }, method === 'HEAD');
    } catch {
      sendJson(response, 503, { error: { code: 'catalogue_unavailable', message: 'Product catalogue is temporarily unavailable.', requestId: id } }, method === 'HEAD');
    }
    return;
  }

  sendJson(response, 404, { error: { code: 'not_found', message: 'The requested endpoint does not exist.', requestId: id } }, method === 'HEAD');
}

/** Force the executable service entrypoint into its fail-closed production policy. */
export function enforceProductionLaunchPolicy(env: NodeJS.ProcessEnv = process.env): void {
  env.NODE_ENV = 'production';
}


export function createVerificationServer(runtime?: VerificationServerRuntime, callbackRelay?: ProviderCallbackRelayRuntime, verificationIdEncryptionKey?: Uint8Array, shutdownSignal?: AbortSignal): Server {
  // Process-local controls are defense-in-depth only and make no fleet-wide
  // quota, cross-instance concurrency or durable replay-prevention guarantee.
  if (runtime?.abuseControlMode !== undefined && runtime.abuseControlMode !== 'process-local-single-instance') {
    throw new Error('Only process-local-single-instance abuse controls are permitted by the no-persistence policy.');
  }
  if (runtime) validateCoverageRegistry(runtime.coverageRegistry);
  const effectiveRuntime = runtime;
  // Default closed: only explicit local development/test or separately approved
  // isolated staging may execute verification. Unknown and production modes stay disabled.
  // Snapshot once so runtime env mutation cannot weaken the request boundary.
  const nodeEnvironment = process.env.NODE_ENV;
  const approvedStaging = nodeEnvironment === 'staging' &&
    process.env.METADUSK_VERIFICATION_STAGING_APPROVED === 'true';
  const nonProductionExecutionAllowed = nodeEnvironment === 'development' ||
    nodeEnvironment === 'test' || approvedStaging;
  const productionNoPersistence = !nonProductionExecutionAllowed;

  if (productionNoPersistence && effectiveRuntime?.nativeVerificationStages) {
    assertProductionEngineQualifications(
      effectiveRuntime.nativeVerificationStages,
      effectiveRuntime.nativeEngineQualifications ?? [],
    );
  }
  // An absent runtime intentionally leaves verification disabled while health
  // and catalogue endpoints remain available for safe image smoke tests.
  // createVerification() returns 503 before reading evidence in that state;
  // a configured production runtime also fails closed at the request boundary
  // under the strict no-persistence release gate.
  const rateLimiter = new StatelessTenantRateLimiter();
  const concurrencyLimiter = effectiveRuntime?.concurrencyLimiter ?? new StatelessTenantConcurrencyLimiter();
  const server = createNodeServer((request, response) => {
    if (shutdownSignal?.aborted) {
      closeRejectedRequest(request, response);
      sendError(response, 503, 'service_shutting_down', 'The service is shutting down.', requestId());
      return;
    }
    void route(request, response, effectiveRuntime, rateLimiter, concurrencyLimiter, productionNoPersistence, callbackRelay, verificationIdEncryptionKey, shutdownSignal).catch(() => {
      if (request.aborted || response.destroyed) return;
      closeRejectedRequest(request, response);
      if (!response.headersSent) {
        sendJson(response, 500, { error: { code: 'internal_error', message: 'An unexpected error occurred.', requestId: requestId() } }, request.method === 'HEAD');
      } else {
        response.destroy();
      }
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;
  return server;
}

export interface ConfiguredVerificationRuntime {
  runtime?: VerificationServerRuntime;
  callbackRelay?: ProviderCallbackRelayRuntime;
  callbackKey?: Buffer;
  verificationIdKey?: Buffer;
}

/** Compose reviewed sandbox/provider adapters from protected non-request configuration. */
export function loadConfiguredVerificationRuntime(
  env: NodeJS.ProcessEnv = process.env,
): ConfiguredVerificationRuntime {
  const smileIdConfiguration = loadSmileIdConfiguration(env);
  if (smileIdConfiguration && smileIdConfiguration.environment !== 'sandbox') {
    throw new Error('The dedicated MTS runtime is restricted to sandbox provider credentials.');
  }
  const asyncProviderRuntime = loadAsyncProviderRuntimeFromEnv(env, smileIdConfiguration);
  const callbackKey = loadCallbackStateKeyFromEnv(env);
  const verificationIdKey = loadVerificationIdKeyFromEnv(env) ?? callbackKey;
  const personaSecrets = loadPersonaWorkflowSecretsFromEnv(env);
  const personaWorkflowAdapters = loadPersonaWorkflowAdaptersFromEnv(env, personaSecrets?.apiKey, personaSecrets?.inquiryTemplateId);
  if (personaWorkflowAdapters.length > 0 && !verificationIdKey) {
    throw new Error('METADUSK_VERIFICATION_ID_KEY_FILE is required when Persona Workflow configuration is present.');
  }
  if (asyncProviderRuntime && !callbackKey) {
    throw new Error('METADUSK_CALLBACK_STATE_KEY_FILE is required when asynchronous provider configuration is present.');
  }

  const basicKycEnabledValue = env.SMILE_ID_BASIC_KYC_ADAPTER_ENABLED ?? 'false';
  if (basicKycEnabledValue !== 'true' && basicKycEnabledValue !== 'false') {
    throw new Error('SMILE_ID_BASIC_KYC_ADAPTER_ENABLED must be true or false.');
  }
  const sourceResolverRuntime = loadCustomerSourceResolverRuntimeFromEnv(env);
  const smileIdIdTypeRegistry = loadSmileIdIdTypeRegistry(env);
  if (sourceResolverRuntime && !smileIdConfiguration) {
    throw new Error('Smile ID credentials are required when customer source resolver registrations are configured.');
  }
  const resolverTransport = sourceResolverRuntime
    ? new PinnedHttpsResolverTransport(sourceResolverRuntime.allowedEndpoints)
    : undefined;
  const basicKycAdapter = smileIdConfiguration && sourceResolverRuntime && resolverTransport
    ? createSmileIdBasicKycAdapter(smileIdConfiguration, smileIdIdTypeRegistry,
        sourceResolverRuntime, resolverTransport, { enabled: basicKycEnabledValue === 'true' })
    : undefined;
  if (basicKycEnabledValue === 'true' && !basicKycAdapter) {
    throw new Error('Basic KYC requires sandbox Smile ID credentials, tenant resolver registrations and at least one evidenced country ID-type activation.');
  }

  const providerAdapters = [
    ...(asyncProviderRuntime?.providerAdapters ?? []),
    ...(basicKycAdapter ? [basicKycAdapter] : []),
    ...personaWorkflowAdapters,
  ];
  const runtime = loadVerificationRuntimeFromEnv(env, {
    providerAdapters,
    ...(asyncProviderRuntime ? { tenantCallbackRegistry: asyncProviderRuntime.tenantCallbackRegistry } : {}),
  });
  if ((asyncProviderRuntime || basicKycEnabledValue === 'true' || personaWorkflowAdapters.length > 0) && !runtime) {
    throw new Error('OIDC and coverage configuration are required when provider adapters are configured.');
  }
  if (personaWorkflowAdapters.some(adapter => adapter.status === 'enabled')) {
    if (!runtime) throw new Error('Persona country coverage is required before sandbox activation.');
    assertPersonaWorkflowCountryCohortQualified(runtime.coverageRegistry, runtime.providerAdapters);
  }
  const callbackRelay = smileIdConfiguration && callbackKey && asyncProviderRuntime
    ? {
        configuration: smileIdConfiguration,
        encryptionKey: callbackKey,
        mtsCallbackBaseUrl: asyncProviderRuntime.mtsCallbackBaseUrl,
        allowedMtsCallbackHosts: asyncProviderRuntime.allowedMtsCallbackHosts,
      }
    : undefined;
  return {
    ...(runtime ? { runtime } : {}),
    ...(callbackRelay ? { callbackRelay } : {}),
    ...(callbackKey ? { callbackKey } : {}),
    ...(verificationIdKey ? { verificationIdKey } : {}),
  };
}


if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  // The production entrypoint always forces production policy before loading config.
  enforceProductionLaunchPolicy();
  const { runtime, callbackRelay, callbackKey, verificationIdKey } = loadConfiguredVerificationRuntime(process.env);
  const port = Number.parseInt(process.env.PORT ?? '8080', 10);
  const host = process.env.HOST ?? '0.0.0.0';
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be an integer between 1 and 65535.');
  const shutdownController = new AbortController();
  const server = createVerificationServer(runtime, callbackRelay, verificationIdKey, shutdownController.signal);
  server.listen(port, host, () => process.stdout.write(`Metadusk Identity service listening on ${host}:${port}\\n`));
  const shutdown = createMtsShutdown(server, [callbackKey, verificationIdKey], (code) => process.exit(code), shutdownController, 5_000);
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
