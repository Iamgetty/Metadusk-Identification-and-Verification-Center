import test from "node:test";
import assert from "node:assert/strict";
import { normalizeRegistrationRequestV02 } from "../src/registration-normalization-v02.mjs";

const valid = {
  tenantId: "tenant-A",
  clientId: "Client-A",
  registrationRequestRef: "Request-001",
  email: " Alice.Example@Example.COM ",
  displayName: "  Alice  Example  "
};

test("v0.2 applies compatibility-first email and display-name normalization", () => {
  const value = normalizeRegistrationRequestV02(valid);
  assert.equal(value.email, "alice.example@example.com");
  assert.equal(value.displayName, "Alice  Example");
  assert.equal(value.tenantId, "tenant-A");
  assert.equal(value.clientId, "Client-A");
  assert.equal(value.registrationRequestRef, "Request-001");
  assert.ok(Object.isFrozen(value));
});

test("v0.2 preserves exact tenant, client and request-reference values", () => {
  const value = normalizeRegistrationRequestV02({
    ...valid, tenantId: " Tenant-A ", clientId: "Client-A", registrationRequestRef: "Req-Case"
  });
  assert.equal(value.tenantId, " Tenant-A ");
  assert.equal(value.clientId, "Client-A");
  assert.equal(value.registrationRequestRef, "Req-Case");
});

test("v0.2 rejects C0 controls and DEL in email before trimming", () => {
  for (const character of ["\\u0000", "\\u0009", "\\u001f", "\\u007f"]) {
    assert.throws(
      () => normalizeRegistrationRequestV02({ ...valid, email: character + valid.email }),
      error => error.code === "DII_REGISTRATION_V02_INVALID_EMAIL"
    );
  }
});

test("v0.2 rejects C0 controls and DEL in display names before trimming", () => {
  for (const character of ["\\u0000", "\\u0009", "\\u001f", "\\u007f"]) {
    assert.throws(
      () => normalizeRegistrationRequestV02({ ...valid, displayName: character + "Alice" }),
      error => error.code === "DII_REGISTRATION_V02_INVALID_DISPLAY_NAME"
    );
  }
});

test("v0.2 rejects malformed UTF-16 scalar sequences in every field", () => {
  for (const field of Object.keys(valid)) {
    assert.throws(
      () => normalizeRegistrationRequestV02({ ...valid, [field]: "\\ud800" }),
      error => error.code === "DII_REGISTRATION_V02_INVALID_UNICODE"
    );
  }
});

test("v0.2 retains compatibility semantics without NFC or local-part case preservation", () => {
  const value = normalizeRegistrationRequestV02({
    ...valid, email: "MiXeD.Local@EXAMPLE.COM", displayName: "e\\u0301"
  });
  assert.equal(value.email, "mixed.local@example.com");
  assert.equal(value.displayName, "e\\u0301");
  assert.notEqual(value.displayName, "\\u00e9");
});

test("v0.2 enforces the existing UTF-16 code-unit limits", () => {
  assert.throws(
    () => normalizeRegistrationRequestV02({ ...valid, email: "a".repeat(249) + "@b.com" }),
    error => error.code === "DII_REGISTRATION_V02_INVALID_EMAIL"
  );
  assert.throws(
    () => normalizeRegistrationRequestV02({ ...valid, displayName: "a".repeat(101) }),
    error => error.code === "DII_REGISTRATION_V02_INVALID_DISPLAY_NAME"
  );
  assert.throws(
    () => normalizeRegistrationRequestV02({ ...valid, displayName: "😀".repeat(51) }),
    error => error.code === "DII_REGISTRATION_V02_INVALID_DISPLAY_NAME"
  );
});

test("v0.2 rejects unknown and missing fields", () => {
  const { displayName, ...missing } = valid;
  assert.throws(() => normalizeRegistrationRequestV02(missing));
  assert.throws(() => normalizeRegistrationRequestV02({ ...valid, extra: "unexpected" }));
});
