/** HTTP adapter for MAS -> DII. Cryptographic verification is an injected, independently reviewed port. */
export class DiiMasRegistrationHttpAdapter {
  constructor({ registrationService, subjectResolutionService, subjectReferenceStatusService, serviceChannel }) {
    if (!registrationService || typeof registrationService.registerIdentity !== 'function') throw new TypeError('A DII MAS registration service is required.');
    if (!serviceChannel || typeof serviceChannel.authenticateTransport !== 'function' || typeof serviceChannel.verifySignedRequest !== 'function' || typeof serviceChannel.signResponse !== 'function') throw new TypeError('A complete authenticated MAS service-channel adapter is required.');
    if (subjectResolutionService !== undefined && typeof subjectResolutionService?.resolveSubject !== 'function') throw new TypeError('A DII MAS subject-resolution service is required when configured.');
    if (subjectReferenceStatusService !== undefined && typeof subjectReferenceStatusService?.resolveSubjectReference !== 'function') throw new TypeError('A DII MAS subject-reference status service is required when configured.');
    this.registrationService = registrationService;
    this.subjectResolutionService = subjectResolutionService ?? null;
    this.subjectReferenceStatusService = subjectReferenceStatusService ?? null;
    this.serviceChannel = serviceChannel;
  }
  async authenticateTransport(requestContext) {
    if (await this.serviceChannel.authenticateTransport(requestContext) !== true) {
      const error = new Error('Authenticated DII service transport is required.');
      error.code = 'DII_SERVICE_AUTH_REQUIRED';
      throw error;
    }
  }
  async verifySignedRequest({ requestContext, rawBody } = {}) {
    if (!Buffer.isBuffer(rawBody)) throw new TypeError('The exact raw request body is required for signature verification.');
    const trustedCaller = await this.serviceChannel.verifySignedRequest({ requestContext, rawBody });
    if (!trustedCaller || typeof trustedCaller.assertOperationAllowed !== 'function') {
      const error = new Error('A verified DII service caller is required.');
      error.code = 'DII_SERVICE_AUTH_REQUIRED';
      throw error;
    }
    return trustedCaller;
  }
  async signResponse({ requestContext, status, body } = {}) {
    const headers = await this.serviceChannel.signResponse({ requestContext, status, body });
    if (!headers || typeof headers.signature !== 'string' || typeof headers['signature-input'] !== 'string' ||
        typeof headers['content-digest'] !== 'string' || typeof headers['x-dii-mas-correlation-id'] !== 'string') {
      throw new Error('DII response signature is unavailable.');
    }
    return Object.freeze({ ...headers });
  }
  async registerIdentity({ trustedCaller, request } = {}) {
    return this.registrationService.registerIdentity({ trustedCaller, request });
  }
  async resolveSubject({ trustedCaller, request } = {}) {
    if (!this.subjectResolutionService) throw Object.assign(new Error('DII MAS subject resolution is not configured.'), { code: 'DII_SUBJECT_RESOLUTION_UNAVAILABLE' });
    return this.subjectResolutionService.resolveSubject({ trustedCaller, request });
  }
  async resolveSubjectReference({ trustedCaller, request } = {}) {
    if (!this.subjectReferenceStatusService) throw Object.assign(new Error('DII MAS subject-reference status is not configured.'), { code: 'DII_SUBJECT_REFERENCE_STATUS_UNAVAILABLE' });
    return this.subjectReferenceStatusService.resolveSubjectReference({ trustedCaller, request });
  }
}
