import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const CONTRACT_VERSION = '0.1';
const EXPECTED_SCHEMA_GIT_BLOB_SHA = '2712c4102e2e54a75edf805489ae6947c6d01ae1';
const schemaBytes = readFileSync(new URL('../contracts/dii-mas/v0.1/messages.schema.json', import.meta.url));
const schemaText = schemaBytes.toString('utf8');
const schema = JSON.parse(schemaText);

const SUPPORTED_KEYWORDS = new Set([
  '$schema', '$defs', '$ref', 'title', 'description', 'oneOf', 'allOf', 'anyOf',
  'if', 'then', 'else', 'not', 'type', 'const', 'enum', 'properties',
  'required', 'additionalProperties', 'items', 'minLength', 'maxLength',
  'pattern', 'format', 'minItems', 'maxItems', 'uniqueItems',
]);

function gitBlobSha(bytes) {
  const header = Buffer.from(`blob ${bytes.length}\0`, 'utf8');
  return createHash('sha1').update(header).update(bytes).digest('hex');
}

function assertSupportedSchema(node, path = '$') {
  if (node === true || node === false) return;
  if (!node || typeof node !== 'object' || Array.isArray(node)) {
    throw new TypeError(`Unsupported JSON Schema node at ${path}.`);
  }
  for (const [keyword, value] of Object.entries(node)) {
    if (!SUPPORTED_KEYWORDS.has(keyword)) {
      throw new TypeError(`Unsupported DII–MAS schema keyword ${keyword} at ${path}.`);
    }
    if (keyword === 'properties' || keyword === '$defs') {
      for (const [name, child] of Object.entries(value)) assertSupportedSchema(child, `${path}/${keyword}/${name}`);
    } else if (['items', 'not', 'if', 'then', 'else'].includes(keyword)) {
      assertSupportedSchema(value, `${path}/${keyword}`);
    } else if (['oneOf', 'allOf', 'anyOf'].includes(keyword)) {
      if (!Array.isArray(value)) throw new TypeError(`Invalid ${keyword} at ${path}.`);
      value.forEach((child, index) => assertSupportedSchema(child, `${path}/${keyword}/${index}`));
    } else if (keyword === 'additionalProperties' && value !== false && value !== true) {
      assertSupportedSchema(value, `${path}/${keyword}`);
    }
  }
}

if (gitBlobSha(schemaBytes) !== EXPECTED_SCHEMA_GIT_BLOB_SHA) {
  throw new Error('DII–MAS v0.1 schema snapshot does not match its pinned MAS source blob.');
}
assertSupportedSchema(schema);

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function resolveLocalRef(ref, root) {
  if (typeof ref !== 'string' || !ref.startsWith('#/')) {
    throw new TypeError('Only local DII–MAS JSON Schema references are supported.');
  }
  const parts = ref.slice(2).split('/').map((part) => part.replace(/~1/g, '/').replace(/~0/g, '~'));
  let current = root;
  for (const part of parts) {
    if (!current || typeof current !== 'object' || !Object.hasOwn(current, part)) {
      throw new TypeError(`Unresolved DII–MAS schema reference ${ref}.`);
    }
    current = current[part];
  }
  return current;
}

function formatValid(value, format) {
  if (format === 'email') return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
  if (format === 'date-time') {
    return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value) &&
      Number.isFinite(Date.parse(value));
  }
  throw new TypeError(`Unsupported DII–MAS schema format ${format}.`);
}

function validateNode(value, node, root, path, errors, depth = 0) {
  if (depth > 64) throw new RangeError('DII–MAS schema validation depth exceeded.');
  if (node === true) return;
  if (node === false) { errors.push({ path, keyword: 'falseSchema', message: 'Value is not permitted.' }); return; }
  if (node.$ref) {
    validateNode(value, resolveLocalRef(node.$ref, root), root, path, errors, depth + 1);
    return;
  }

  if (node.oneOf) {
    const matches = node.oneOf.filter((candidate) => validateNodeResult(value, candidate, root, path, depth + 1));
    if (matches.length !== 1) errors.push({ path, keyword: 'oneOf', message: 'Value must match exactly one message schema.' });
  }
  if (node.allOf) {
    for (const candidate of node.allOf) validateNode(value, candidate, root, path, errors, depth + 1);
  }
  if (node.anyOf && !node.anyOf.some((candidate) => validateNodeResult(value, candidate, root, path, depth + 1))) {
    errors.push({ path, keyword: 'anyOf', message: 'Value does not match an allowed schema.' });
  }
  if (node.not && validateNodeResult(value, node.not, root, path, depth + 1)) {
    errors.push({ path, keyword: 'not', message: 'Value matches a prohibited schema.' });
  }
  if (node.if) {
    const branch = validateNodeResult(value, node.if, root, path, depth + 1) ? node.then : node.else;
    if (branch) validateNode(value, branch, root, path, errors, depth + 1);
  }

  if (node.type) {
    const matches = node.type === 'object' ? isObject(value) :
      node.type === 'array' ? Array.isArray(value) :
      node.type === 'string' ? typeof value === 'string' :
      node.type === 'integer' ? Number.isSafeInteger(value) :
      node.type === 'number' ? typeof value === 'number' && Number.isFinite(value) :
      node.type === 'boolean' ? typeof value === 'boolean' : false;
    if (!matches) { errors.push({ path, keyword: 'type', message: `Expected ${node.type}.` }); return; }
  }
  if (Object.hasOwn(node, 'const') && !Object.is(value, node.const)) {
    errors.push({ path, keyword: 'const', message: 'Value does not match the required constant.' });
  }
  if (node.enum && !node.enum.some((candidate) => Object.is(candidate, value))) {
    errors.push({ path, keyword: 'enum', message: 'Value is not an allowed option.' });
  }

  if (typeof value === 'string') {
    const length = [...value].length;
    if (node.minLength !== undefined && length < node.minLength) errors.push({ path, keyword: 'minLength', message: 'String is too short.' });
    if (node.maxLength !== undefined && length > node.maxLength) errors.push({ path, keyword: 'maxLength', message: 'String is too long.' });
    if (node.pattern && !new RegExp(node.pattern).test(value)) errors.push({ path, keyword: 'pattern', message: 'String format is invalid.' });
    if (node.format && !formatValid(value, node.format)) errors.push({ path, keyword: 'format', message: `String does not match ${node.format} format.` });
  }

  if (Array.isArray(value)) {
    if (node.minItems !== undefined && value.length < node.minItems) errors.push({ path, keyword: 'minItems', message: 'Array has too few items.' });
    if (node.maxItems !== undefined && value.length > node.maxItems) errors.push({ path, keyword: 'maxItems', message: 'Array has too many items.' });
    if (node.uniqueItems && new Set(value.map((item) => JSON.stringify(item))).size !== value.length) {
      errors.push({ path, keyword: 'uniqueItems', message: 'Array items must be unique.' });
    }
    if (node.items) value.forEach((item, index) => validateNode(item, node.items, root, `${path}[${index}]`, errors, depth + 1));
  }

  if (isObject(value)) {
    for (const key of node.required ?? []) {
      if (!Object.hasOwn(value, key)) errors.push({ path: `${path}.${key}`, keyword: 'required', message: 'Required property is missing.' });
    }
    const properties = node.properties ?? {};
    for (const [key, child] of Object.entries(value)) {
      if (Object.hasOwn(properties, key)) {
        validateNode(child, properties[key], root, `${path}.${key}`, errors, depth + 1);
      } else if (node.additionalProperties === false) {
        errors.push({ path: `${path}.${key}`, keyword: 'additionalProperties', message: 'Property is not declared by the contract.' });
      } else if (isObject(node.additionalProperties) || node.additionalProperties === true || node.additionalProperties === false) {
        if (isObject(node.additionalProperties)) validateNode(child, node.additionalProperties, root, `${path}.${key}`, errors, depth + 1);
      }
    }
  }
}

function validateNodeResult(value, node, root, path, depth = 0) {
  const errors = [];
  validateNode(value, node, root, path, errors, depth);
  return errors.length === 0;
}

function resultFor(value, node) {
  const errors = [];
  validateNode(value, node, schema, '$', errors);
  return Object.freeze({
    valid: errors.length === 0,
    errors: Object.freeze(errors.map((error) => Object.freeze(error))),
  });
}

function assertValid(result) {
  if (!result.valid) {
    const error = new TypeError(`DII–MAS message does not match contract v${CONTRACT_VERSION}.`);
    error.code = 'DII_MAS_CONTRACT_INVALID';
    error.validationErrors = result.errors;
    throw error;
  }
}

export const DII_MAS_CONTRACT_SCHEMA_SOURCE = Object.freeze({
  contractVersion: CONTRACT_VERSION,
  repository: 'Iamgetty/Metadusk-Authentication-System',
  commit: '4a39079e70ba391d5972a708e3e6fd6c3e2b2226',
  path: 'api/contracts/dii-mas/v0.1/messages.schema.json',
  gitBlobSha: EXPECTED_SCHEMA_GIT_BLOB_SHA,
});

export function validateDiiMasMessage(message) {
  return resultFor(message, schema);
}

export function validateIdentityRegistrationRequest(message) {
  return resultFor(message, schema.$defs.IdentityRegistrationRequest);
}

export function validateIdentityRegistrationResponse(message) {
  return resultFor(message, schema.$defs.IdentityRegistrationResponse);
}

export function assertValidDiiMasMessage(message) {
  assertValid(validateDiiMasMessage(message));
  return message;
}

export function assertValidIdentityRegistrationRequest(message) {
  assertValid(validateIdentityRegistrationRequest(message));
  return message;
}

export function assertValidIdentityRegistrationResponse(message) {
  assertValid(validateIdentityRegistrationResponse(message));
  return message;
}
