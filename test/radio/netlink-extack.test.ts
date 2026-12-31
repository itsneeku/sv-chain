// `NETLINK_EXT_ACK` is turned on in `NetlinkSocket.connect`, so the kernel attaches a sentence
// explaining what it objected to. These check that the sentence survives to the thrown error,
// in both shapes the kernel sends it (capped and uncapped echo of the request), and that a
// failure names the command instead of only the errno.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatNetlinkError,
  parseNetlinkError,
  NETLINK_GENERIC,
  NetlinkSocket,
} from '../../src/radio/netlink.ts';
import { Nl80211 } from '../../src/radio/nl80211.ts';
import {
  attr,
  bytes,
  errorFor,
  FakeKernel,
  familyReply,
  GENL_ID_CTRL,
  u32,
} from './fake-kernel.ts';

const NLM_F_CAPPED = 0x100;
const NLM_F_ACK_TLVS = 0x200;
const EOPNOTSUPP = 95;

/** An NLMSG_ERROR payload: the error code, then the echoed request, then the TLVs. */
function errorPayload(code: number, echoed: Uint8Array, tlvs: Uint8Array): Uint8Array {
  const codeBytes = new Uint8Array(4);
  new DataView(codeBytes.buffer).setInt32(0, code, true);
  const body = bytes(codeBytes, echoed);
  const padded = new Uint8Array((body.length + 3) & ~3);
  padded.set(body);
  return bytes(padded, tlvs);
}

function header(totalLength: number): Uint8Array {
  const out = new Uint8Array(16);
  new DataView(out.buffer).setUint32(0, totalLength, true);
  return out;
}

function messageTlv(text: string): Uint8Array {
  return attr(1, bytes(new TextEncoder().encode(text), new Uint8Array(1)));
}

test('a capped error carries the ext-ack string after the 16-byte echoed header', () => {
  const payload = errorPayload(-EOPNOTSUPP, header(48), messageTlv('control port over nl80211 not supported'));
  const parsed = parseNetlinkError(payload, NLM_F_CAPPED | NLM_F_ACK_TLVS);

  assert.equal(parsed.code, -EOPNOTSUPP);
  assert.equal(parsed.message, 'control port over nl80211 not supported');
});

test('an uncapped error echoes the whole request, and the TLVs come after all of it', () => {
  // 16-byte header plus 32 bytes of echoed request body; a parser that assumed the capped
  // layout would read those 32 bytes as attributes and find nothing, or worse, garbage.
  const echoed = bytes(header(48), new Uint8Array(32).fill(0xaa));
  const payload = errorPayload(-EOPNOTSUPP, echoed, bytes(messageTlv('bad attribute'), attr(2, u32(12))));
  const parsed = parseNetlinkError(payload, NLM_F_ACK_TLVS);

  assert.equal(parsed.code, -EOPNOTSUPP);
  assert.equal(parsed.message, 'bad attribute');
  assert.equal(parsed.offset, 12);
});

test('without NLM_F_ACK_TLVS the echoed request is not read as attributes', () => {
  const echoed = bytes(header(48), new Uint8Array(32).fill(0xaa));
  const parsed = parseNetlinkError(errorPayload(-EOPNOTSUPP, echoed, new Uint8Array(0)), 0);

  assert.equal(parsed.code, -EOPNOTSUPP);
  assert.equal(parsed.message, undefined);
  assert.equal(parsed.offset, undefined);
});

test('a plain ack (code 0) parses as success', () => {
  assert.equal(parseNetlinkError(errorPayload(0, header(32), new Uint8Array(0)), NLM_F_CAPPED).code, 0);
});

test('the formatted error names the command, the errno and the number', () => {
  assert.equal(
    formatNetlinkError('NL80211_CMD_CONNECT', { code: -EOPNOTSUPP, message: 'control port over nl80211 not supported' }),
    'NL80211_CMD_CONNECT failed: EOPNOTSUPP (-95) \u2014 "control port over nl80211 not supported"',
  );
  assert.equal(formatNetlinkError('RTM_NEWADDR', { code: -1 }), 'RTM_NEWADDR failed: EPERM (-1)');
});

test('a failed nl80211 command throws with its own name and the kernel\u2019s explanation', async () => {
  const kernel = new FakeKernel((request) => {
    if (request.type === GENL_ID_CTRL) return familyReply(request);
    return [errorFor(request, -EOPNOTSUPP, { message: 'control port over nl80211 not supported' })];
  });

  const nl = await Nl80211.connect(kernel);
  await assert.rejects(
    nl.disconnect(7),
    (error: Error) =>
      error.message ===
      'NL80211_CMD_DISCONNECT failed: EOPNOTSUPP (-95) \u2014 "control port over nl80211 not supported"',
  );
});

test('an unnamed request still reports its message type', async () => {
  const kernel = new FakeKernel((request) => [errorFor(request, -1, { message: 'no' })]);
  const sock = await NetlinkSocket.connect(kernel, NETLINK_GENERIC);

  await assert.rejects(sock.request(42, new Uint8Array(0)), {
    message: 'netlink type=42 failed: EPERM (-1) \u2014 "no"',
  });
});
