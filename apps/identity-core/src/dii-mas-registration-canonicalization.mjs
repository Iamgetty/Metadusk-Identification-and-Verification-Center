const FRAME_PREFIX = Buffer.from('DII-MAS-REGISTRATION\0v0.2\0', 'utf8');
const FIELD_IDS = Object.freeze({
  tenantId: 1,
  clientId: 2,
  registrationRequestRef: 3,
  email: 4,
  displayName: 5,
});
const MAX_FRAME_BYTES = 4096;

function assertUnicodeScalars(value, field) {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError(field + ' contains malformed UTF-16.');
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new TypeError(field + ' contains malformed UTF-16.');
    }
  }
}

function requiredOpaqueIdentifier(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max ||
      value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  assertUnicodeScalars(value, field);
  return value;
}

export function normalizeDiiMasRegistrationIdentity(identity) {
  if (!identity || typeof identity !== 'object' || Array.isArray(identity) ||
      Object.keys(identity).some(key => !['email', 'displayName'].includes(key)) ||
      typeof identity.email !== 'string' || typeof identity.displayName !== 'string') {
    throw new TypeError('Identity request is invalid.');
  }
  assertUnicodeScalars(identity.email, 'email');
  assertUnicodeScalars(identity.displayName, 'displayName');
  if (/[\u0000-\u001f\u007f]/.test(identity.email) ||
      /[\u0000-\u001f\u007f]/.test(identity.displayName)) {
    throw new TypeError('Identity attributes contain prohibited control characters.');
  }

  const email = identity.email.trim().toLowerCase();
  const displayName = identity.displayName.trim();
  if (email.length < 1 || email.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new TypeError('email is invalid.');
  }
  if (displayName.length < 1 || displayName.length > 100) {
    throw new TypeError('displayName is invalid.');
  }
  return Object.freeze({ email, displayName });
}

export function encodeDiiMasRegistrationRequestFrame({
  tenantId, clientId, registrationRequestRef, identity,
}) {
  const tenant = requiredOpaqueIdentifier(tenantId, 'tenantId', 256);
  const client = requiredOpaqueIdentifier(clientId, 'clientId', 512);
  const requestRef = requiredOpaqueIdentifier(registrationRequestRef, 'registrationRequestRef', 512);
  const normalized = normalizeDiiMasRegistrationIdentity(identity);
  const values = [
    [FIELD_IDS.tenantId, tenant],
    [FIELD_IDS.clientId, client],
    [FIELD_IDS.registrationRequestRef, requestRef],
    [FIELD_IDS.email, normalized.email],
    [FIELD_IDS.displayName, normalized.displayName],
  ];

  const chunks = [FRAME_PREFIX];
  let total = FRAME_PREFIX.length;
  for (const [fieldId, value] of values) {
    const bytes = Buffer.from(value, 'utf8');
    const header = Buffer.alloc(6);
    header.writeUInt16BE(fieldId, 0);
    header.writeUInt32BE(bytes.length, 2);
    chunks.push(header, bytes);
    total += header.length + bytes.length;
    if (total > MAX_FRAME_BYTES) {
      throw new RangeError('DII–MAS registration frame is too large.');
    }
  }
  return Buffer.concat(chunks, total);
}
