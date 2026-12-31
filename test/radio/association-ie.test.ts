// Byte-diff against kinnay's LDN library (`ldn/wlan.py`), `RSNElement.encode()` +
// `encode_elements()` — the live-proven cipher-suite negotiation this driver builds itself
// (see linux.ts's `buildAssociationIe`: it is protocol-neutral metadata, not LDN knowledge).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildAssociationIe } from '../../src/radio/linux.ts';

function toHex(data: Uint8Array): string {
  return Buffer.from(data).toString('hex');
}

test('the fixed RSN element alone matches the Python oracle', () => {
  assert.equal(toHex(buildAssociationIe()), '30140100000fac040100000fac040100000fac020c00');
});

test('a caller-supplied element is merged in, sorted by id', () => {
  const extra = [{ id: 221, bytes: new Uint8Array([0xde, 0xad, 0xbe, 0xef]) }];
  assert.equal(toHex(buildAssociationIe(extra)), '30140100000fac040100000fac040100000fac020c00dd04deadbeef');
});

test('two caller-supplied elements sharing an id both survive, in order (what the old Map-based version could not do)', () => {
  const extra = [
    { id: 221, bytes: new Uint8Array([1, 2]) },
    { id: 221, bytes: new Uint8Array([3, 4]) },
  ];
  const rsn = '30140100000fac040100000fac040100000fac020c00';
  assert.equal(toHex(buildAssociationIe(extra)), rsn + 'dd020102' + 'dd020304');
});
