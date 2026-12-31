import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertGadgetBytes, GadgetError } from '../../src/rop/gadget.ts';

const CATALOGUE = Object.freeze({ 0x396c40: 'e20740f9f44f41a9e00302aafe0742f8' });

test('assertGadgetBytes passes when the catalogue entry starts with the expected bytes', () => {
  assert.doesNotThrow(() => assertGadgetBytes(0x396c40, 'e20740f9', CATALOGUE));
  // Case-insensitive, since hex is conventionally lowercase but not always typed that way.
  assert.doesNotThrow(() => assertGadgetBytes(0x396c40, 'E20740F9', CATALOGUE));
});

test('assertGadgetBytes throws when the address is not in the catalogue', () => {
  assert.throws(() => assertGadgetBytes(0x999999, 'aabbcc', CATALOGUE), GadgetError);
});

test('assertGadgetBytes throws when the bytes do not match (a silently repointed constant)', () => {
  assert.throws(() => assertGadgetBytes(0x396c40, 'ffffffff', CATALOGUE), GadgetError);
});
