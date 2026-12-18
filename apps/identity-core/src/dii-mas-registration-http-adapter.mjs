/** HTTP adapter for MAS -> DII. Cryptographic verification is an injected, independently reviewed port. */
export class DiiMasRegistrationHttpAdapter {
  constructor({ registrationService, serviceChannel }) {
    if (!registrationService || typeof registrationService.registerIdentity !== 'function') throw new TypeError('A DII MAS registration service is required.');
    if (!serviceChannel || typeof serviceChannel.authenticateTransport !== 'function' || typeof serviceChannel.verifySignedRequest !== 'function') throw new TypeError('A two-phase authenticated MAS service-channel adapter is required.');
    this.registrationService = registrationService;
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
  async registerIdentity({ trustedCaller, request } = {}) {
    return this.registrationService.registerIdentity({ trustedCaller, request });
  }
}
