import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NlaBuilder, parseAttributes, getU8, getU16, getU32, getString, getBytes } from '../../src/radio/nla.ts';

test('every attribute type round-trips through encode/decode', () => {
  const built = new NlaBuilder()
    .u8(1, 7)
    .u16(2, 1234)
    .u32(3, 0xdeadbeef)
    .flag(4)
    .bytes(5, new Uint8Array([1, 2, 3]))
    .string(6, 'phy0')
    .build();

  const attrs = parseAttributes(built);
  assert.equal(getU8(attrs, 1), 7);
  assert.equal(getU16(attrs, 2), 1234);
  assert.equal(getU32(attrs, 3), 0xdeadbeef);
  assert.deepEqual(getBytes(attrs, 4), new Uint8Array(0));
  assert.deepEqual(getBytes(attrs, 5), new Uint8Array([1, 2, 3]));
  assert.equal(getString(attrs, 6), 'phy0');
});

test('a nested attribute decodes as its own TLV list', () => {
  const inner = new NlaBuilder().u32(10, 99);
  const outer = new NlaBuilder().nested(20, inner).build();
  const attrs = parseAttributes(outer);
  const nestedBytes = getBytes(attrs, 20);
  assert.ok(nestedBytes);
  assert.equal(getU32(parseAttributes(nestedBytes), 10), 99);
});

test('each attribute is padded to a 4-byte boundary, matching the kernel ABI', () => {
  // A 1-byte value TLV is 5 bytes (4-byte header + 1), padded to 8.
  const built = new NlaBuilder().u8(1, 0xff).u32(2, 1).build();
  assert.equal(built.length, 8 + 8); // u8 attr padded to 8, u32 attr is exactly 8
});

test('a header cut short by truncation is dropped, not thrown', () => {
  const built = new NlaBuilder().u8(1, 7).build();
  const truncated = built.slice(0, 3); // fewer than the 4-byte TLV header
  const attrs = parseAttributes(truncated);
  assert.equal(attrs.size, 0);
});
