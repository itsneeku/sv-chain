// Byte-diff against a capture of a real, hardware-sent run of bug 1
//. Its records carry the exact wire bytes a real console
// accepted and replied with; that capture is the oracle, not a value re-derived in TypeScript.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mainBaseFromLeak } from '../../src/entry/index.ts';
import { port2 } from '../../src/pia/index.ts';
import { buildType10Erase, buildType6Leak, parseType9 } from '../../src/session/leakAttack.ts';

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(data: Uint8Array): string {
  return Array.from(data, (b) => b.toString(16).padStart(2, '0')).join('');
}

// The capture's two `leak_sent` records (its `leak_key`/`leak_capacity`/`leak_count` defaults).
const CAPTURED_TYPE6_BODY =
  '06b905b905b9060580ff00bc09000000000000000000bc808000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080fe00b901833de5d57e239c0a6e07ba04b90183b023d28577769fe7b90183d32c736b9d1635f6b90183d6e2865fec2f4c53b901830efa6483ebc092fdbc04010203042800';
const CAPTURED_TYPE3_BODY = '03b90280febc09000000000000000000';

test('buildType6Leak reproduces the captured type-6 body byte for byte', { timeout: 5000 }, () => {
  const creatorId = 0x6e0a9c237ed5e53dn;
  const listIds = [0xe79f767785d223b0n, 0xf635169d6b732cd3n, 0x534c2fec5f86e2d6n, 0xfd92c0eb8364fa0en];
  const body = buildType6Leak(creatorId, { key: 0xfe, capacity: 0xff, count: 40, listIds, codes: new Uint8Array([1, 2, 3, 4]), creatorCode: 7 });
  assert.equal(toHex(body), CAPTURED_TYPE6_BODY);
});

test('port2.buildJoin reproduces the captured type-3 body byte for byte', { timeout: 5000 }, () => {
  assert.equal(toHex(port2.buildJoin(0xfe)), CAPTURED_TYPE3_BODY);
});

test('buildType10Erase reproduces a captured cleanup erase byte for byte', { timeout: 5000 }, () => {
  const body = buildType10Erase(0xfe, 0x6e0a9c237ed5e53dn);
  assert.equal(toHex(body), '0ab90280feb901833de5d57e239c0a6e');
});

// Every `data` record on protocol 0x80 port 2 from the same run: 34 real type-9 replies (one run of
// cleanup's own type-8/other traffic excluded) plus one non-type-9 line, kept to prove parseType9
// rejects it rather than misparsing it.
const CAPTURED_TYPE9_DATA = [
  '09b90380fe07b901833de5d57e239c0a6e',
  '09b90380fe01b90183b023d28577769fe7',
  '09b90380fe02b90183d32c736b9d1635f6',
  '09b90380fe03b90183d6e2865fec2f4c53',
  '09b90380fe04b901830efa6483ebc092fd',
  '09b90380fe28b901830102030428000000',
  '09b90380fe00b90183e027353b23000000',
  '09b90380fe00b901834081f11923000000',
  '09b90380fe00b90118',
  '09b90380fe80e0b90108',
  '09b90380fe35b90183308be7ea01000000',
  '09b90380fe3bb90183e09ab5c775000000',
  '09b90380fe00b90183f80190ca75000000',
  '09b90380fe00b90183500490ca75000000',
  '09b90380fe00b9018340ae621a23000000',
  '09b90380fe40b90183984f85b322000000',
  '09b90380fe8081b9018380ad621a23000000',
  '09b90380fe80f1b90183000040ec64cc4d99',
  '09b90380fe19b901830000000001000000',
  '09b90380fe00b90183003096cadf000000',
  '09b90380fe00b90183708be7ea01000000',
  '09b90380fe00b901838031f6c675000000',
  '09b90380fe18b9013d',
  '09b90380fe00b90181ac01',
  '09b90380fe00b90183008c451b23000000',
  '09b90380fe00b901838096131a23000000',
  '09b90380fe00b90183b08be7ea01000000',
  '09b90380fe00b90183002cf6c675000000',
  '09b90380fe00b90183c01ec31a23000000',
  '09b90380fe00b90183e08be7ea01000000',
  '09b90380fe00b90183685a53c775000000',
  '09b90380fe00b90183008ce7ea01000000',
  '09b90380fe00b90183202bf6c675000000',
  '09b90380fe05b90183000040ec64cc4d99',
];

test('parseType9 decodes every captured type-9 reply, and feeding them to mainBaseFromLeak reproduces its recorded verdict', { timeout: 5000 }, () => {
  const entries = [];
  for (const hex of CAPTURED_TYPE9_DATA) {
    const parsed = parseType9(fromHex(hex));
    assert.ok(parsed !== null, `failed to parse: ${hex}`);
    entries.push(...parsed);
  }
  assert.equal(entries.length, 34);
  assert.equal(entries[0]!.key, 254);
  assert.equal(entries[0]!.tag, 7);
  assert.equal(entries[0]!.id, 0x6e0a9c237ed5e53dn);

  const result = mainBaseFromLeak(entries);
  // This run's two-site gate (unicast/broadcast return address + a stack-pointer frame check) does
  // not confirm a base for this particular capture — a real, measured outcome, not a wish: it still
  // finds the unicast return site (x30) exactly, which is what proves the wire decode is right.
  assert.equal(result.ok, false);
  assert.equal(result.loop, 'unicast');
  assert.equal(result.x30, 0x75c7b59ae0n);
  assert.equal(result.mainBase, 0x75c6205000n);
  assert.equal(result.x29, null);
  assert.equal(result.failedGate, 'frame pointer');
});

test('parseType9 is hostile to malformed input: empty is [], garbage is null, never a thrown exception', { timeout: 5000 }, () => {
  assert.deepEqual(parseType9(new Uint8Array(0)), []);
  assert.equal(parseType9(new Uint8Array([0xff, 0xff, 0xff])), null);
  assert.equal(parseType9(fromHex('09b903')), null); // truncated after the outer tuple header
});
