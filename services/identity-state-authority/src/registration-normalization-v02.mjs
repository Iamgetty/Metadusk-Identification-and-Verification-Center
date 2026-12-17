const EMAIL_SHAPE = /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/;
const CONTROL_CHARACTERS = /[\\u0000-\\u001f\\u007f]/u;

function invalid(field, code = "DII_REGISTRATION_V02_INVALID_INPUT") {
  return Object.assign(new TypeError(code), { code, field });
}

function assertUnicodeScalars(value, field) {
  if (typeof value !== "string") throw invalid(field);
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw invalid(field, "DII_REGISTRATION_V02_INVALID_UNICODE");
      i += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw invalid(field, "DII_REGISTRATION_V02_INVALID_UNICODE");
    }
  }
}

export function normalizeIdentityProfileV02(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).some(key => !["email", "displayName"].includes(key)) ||
      !Object.hasOwn(value, "email") || !Object.hasOwn(value, "displayName")) {
    throw invalid("profile");
  }
  assertUnicodeScalars(value.email, "email");
  assertUnicodeScalars(value.displayName, "displayName");
  if (CONTROL_CHARACTERS.test(value.email)) throw invalid("email", "DII_REGISTRATION_V02_INVALID_EMAIL");
  if (CONTROL_CHARACTERS.test(value.displayName)) throw invalid("displayName", "DII_REGISTRATION_V02_INVALID_DISPLAY_NAME");

  const email = value.email.trim().toLowerCase();
  if (email.length < 1 || email.length > 254 || !EMAIL_SHAPE.test(email)) {
    throw invalid("email", "DII_REGISTRATION_V02_INVALID_EMAIL");
  }
  const displayName = value.displayName.trim();
  if (displayName.length < 1 || displayName.length > 100) {
    throw invalid("displayName", "DII_REGISTRATION_V02_INVALID_DISPLAY_NAME");
  }
  return Object.freeze({ email, displayName });
}

/**
 * Applies the owner-approved compatibility-first DII/MAS registration v0.2
 * profile. v0.1 callers must not use this function.
 */
export function normalizeRegistrationRequestV02(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw invalid("request");
  const fields = ["tenantId", "clientId", "registrationRequestRef", "email", "displayName"];
  const allowed = new Set(fields);
  if (Object.keys(input).some(key => !allowed.has(key))) throw invalid("request");
  const result = {};
  for (const field of ["tenantId", "clientId", "registrationRequestRef"]) {
    if (!Object.hasOwn(input, field)) throw invalid(field);
    assertUnicodeScalars(input[field], field);
    if (input[field].length === 0) throw invalid(field);
    result[field] = input[field];
  }
  const profile = normalizeIdentityProfileV02({
    email: input.email,
    displayName: input.displayName
  });
  return Object.freeze({ ...result, ...profile });
}
