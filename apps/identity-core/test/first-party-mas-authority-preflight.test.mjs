import test from 'node:test';
import assert from 'node:assert/strict';
import { requireFirstPartyMasAuthority } from '../src/first-party-mas-authority-preflight.mjs';

test('requires an explicit canonical MAS authority identifier', () => {
  assert.equal(requireFirstPartyMasAuthority('mas-prod-authority'), 'mas-prod-authority');
  for (const value of [undefined, null, '', ' ', ' mas-prod-authority', 'mas-prod-authority ']) {
    assert.throws(
      () => requireFirstPartyMasAuthority(value),
      error => error.code === 'DII_MAS_AUTHORITY_ID_REQUIRED',
    );
  }
});
