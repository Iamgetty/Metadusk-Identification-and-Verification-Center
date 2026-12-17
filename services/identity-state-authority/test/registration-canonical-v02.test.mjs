import test from "node:test";
import assert from "node:assert/strict";
import { encodeRegistrationRequestV02 } from "../src/registration-canonical-v02.mjs";
const baseline = { tenantId:"tenant-a", clientId:"client-a", registrationRequestRef:"req-001", email:"alice@example.com", displayName:"Alice Example" };
const expectedHex = "4449492d4d41532d524547495354524154494f4e0076302e320000010000000874656e616e742d61000200000008636c69656e742d610003000000077265712d303031000400000011616c696365406578616d706c652e636f6d00050000000d416c696365204578616d706c65";
test("candidate v0.2 framing matches the language-neutral baseline vector", () => { assert.equal(encodeRegistrationRequestV02(baseline).toString("hex"), expectedHex); });
test("candidate v0.2 framing is stable and binds tenant, client and request reference", () => {
 const original=encodeRegistrationRequestV02(baseline); assert.deepEqual(encodeRegistrationRequestV02({...baseline}),original);
 for (const field of ["tenantId","clientId","registrationRequestRef"]) { const changed={...baseline,[field]:baseline[field]+"-other"}; assert.notDeepEqual(encodeRegistrationRequestV02(changed),original); }
});
test("candidate v0.2 framing rejects missing, empty, unknown and non-string fields", () => {
 const {displayName,...missing}=baseline;
 assert.throws(()=>encodeRegistrationRequestV02(missing),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_INVALID");
 assert.throws(()=>encodeRegistrationRequestV02({...baseline,displayName:""}),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_INVALID");
 assert.throws(()=>encodeRegistrationRequestV02({...baseline,extra:"no"}),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_INVALID");
 assert.throws(()=>encodeRegistrationRequestV02({...baseline,email:42}),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_INVALID");
});
test("candidate v0.2 framing rejects malformed Unicode scalar sequences", () => {
 assert.throws(()=>encodeRegistrationRequestV02({...baseline,displayName:"\ud800"}),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_INVALID");
 assert.throws(()=>encodeRegistrationRequestV02({...baseline,displayName:"\udc00"}),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_INVALID");
});
test("candidate v0.2 framing enforces the KMS 4096-byte message bound", () => {
 assert.throws(()=>encodeRegistrationRequestV02({...baseline,displayName:"x".repeat(4096)}),e=>e.code==="DII_REGISTRATION_CANONICAL_INPUT_TOO_LARGE");
});
