// Byte-diff against kinnay's LDN library (`ldn/wlan.py`), `RadiotapFrame`/`BeaconFrame`/
// `ActionFrame` — the live-proven Python radiotap and 802.11 codec. Delete at M6 along with
// the rest of the byte-diff suite.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeRadiotap, parseManagementFrame, IEEE80211_STYPE_BEACON, IEEE80211_STYPE_ACTION } from '../../src/radio/radiotap.ts';
import { formatMac } from '../../src/radio/mac.ts';

function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

test('radiotap: flags + frequency present, FCS flag strips the trailing 4 bytes', () => {
  const captured = hex(
    '000010000a000000100085098004000048454c4c4f2d4652414d452d424f44592d30313233343536373839deadbeef',
  );
  const rt = decodeRadiotap(captured);
  assert.ok(rt);
  assert.equal(rt.flags, 0x10);
  assert.equal(rt.frequency, 2437);
  assert.equal(Buffer.from(rt.frame).toString(), 'HELLO-FRAME-BODY-0123456789');
});

test('radiotap: mactime + flags + rate present, no FCS to strip', () => {
  const captured = hex('00001800070000008877665544332211000c000000000000414243444546');
  const rt = decodeRadiotap(captured);
  assert.ok(rt);
  assert.equal(rt.flags, 0);
  assert.equal(rt.frequency, undefined);
  assert.equal(Buffer.from(rt.frame).toString(), 'ABCDEF');
});

test('a beacon inside radiotap decodes into bssid + ssid + every element', () => {
  const captured = hex(
    '000010000a000000000085098004000080000000ffffffffffffaabbccddeeffaabbccddeeff000039300000000000006400110400064d5953534944030106',
  );
  const rt = decodeRadiotap(captured);
  assert.ok(rt);
  const mgmt = parseManagementFrame(rt.frame);
  assert.ok(mgmt);
  assert.equal(mgmt.subtype, IEEE80211_STYPE_BEACON);
  assert.equal(formatMac(mgmt.source), 'aa:bb:cc:dd:ee:ff');
  assert.equal(Buffer.from(mgmt.elements.find((e) => e.id === 0)!.bytes).toString(), 'MYSSID');
  assert.deepEqual(mgmt.elements.find((e) => e.id === 3)?.bytes, new Uint8Array([6]));
});

test('an LDN advertisement rides a vendor Action frame: its whole body becomes one synthesized element (id 221, @sv-chain/ldn\'s own convention)', () => {
  const captured = hex(
    '000010000a00000000006c0980040000d0000000ffffffffffff112233445566ffffffffffff00007f0022aa0400010148454c4c4f',
  );
  const rt = decodeRadiotap(captured);
  assert.ok(rt);
  const mgmt = parseManagementFrame(rt.frame);
  assert.ok(mgmt);
  assert.equal(mgmt.subtype, IEEE80211_STYPE_ACTION);
  assert.equal(formatMac(mgmt.source), '11:22:33:44:55:66');
  assert.equal(mgmt.elements.length, 1);
  assert.equal(mgmt.elements[0]!.id, 221);
  assert.equal(Buffer.from(mgmt.elements[0]!.bytes).toString('hex'), '7f0022aa0400010148454c4c4f');
});

test('a radiotap frame with an unknown version is rejected, not misparsed', () => {
  const bad = hex('01000400'); // version 1 (only 0 is defined), length 4, no present words
  assert.equal(decodeRadiotap(bad), undefined);
});
