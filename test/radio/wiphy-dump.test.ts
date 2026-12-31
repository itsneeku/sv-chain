// A GET_WIPHY dump without NL80211_ATTR_SPLIT_WIPHY_DUMP has to fit a phy's whole description
// into one netlink message, which a card with 2.4 + 5 + 6 GHz channel lists does not. With the
// flag the kernel answers in fragments instead, so these check both halves of that change: the
// flag goes out, and the fragments come back merged rather than read one at a time.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeWiphyDump, Nl80211, NL80211_IFTYPE_MONITOR, NL80211_IFTYPE_STATION } from '../../src/radio/nl80211.ts';
import { parseAttributes } from '../../src/radio/nla.ts';
import {
  attr,
  bytes,
  doneFor,
  FakeKernel,
  familyReply,
  genlPayload,
  GENL_ID_CTRL,
  NLM_F_MULTI,
  nlmsg,
  u32,
  type FakeRequest,
} from './fake-kernel.ts';

const NL80211_CMD_GET_WIPHY = 1;
const NL80211_ATTR_WIPHY = 1;
const NL80211_ATTR_WIPHY_NAME = 2;
const NL80211_ATTR_SUPPORTED_IFTYPES = 32;
const NL80211_ATTR_CIPHER_SUITES = 57;
const NL80211_ATTR_SPLIT_WIPHY_DUMP = 174;
const WLAN_CIPHER_SUITE_CCMP = 0x000f_ac04;
const NL80211_FAMILY_ID = 28;

function phyName(name: string): Uint8Array {
  return attr(NL80211_ATTR_WIPHY_NAME, bytes(new TextEncoder().encode(name), new Uint8Array(1)));
}

/** One fragment of a split dump: the phy's index and name, which the kernel repeats on every
 * fragment, plus whatever that fragment is carrying. */
function fragment(request: FakeRequest, index: number, name: string, rest: Uint8Array): Uint8Array {
  const attrs = bytes(attr(NL80211_ATTR_WIPHY, u32(index)), phyName(name), rest);
  return nlmsg(NL80211_FAMILY_ID, NLM_F_MULTI, request.seq, genlPayload(NL80211_CMD_GET_WIPHY, attrs));
}

function iftypes(...ids: number[]): Uint8Array {
  return attr(NL80211_ATTR_SUPPORTED_IFTYPES, bytes(...ids.map((id) => attr(id, new Uint8Array(0)))));
}

test('mergeWiphyDump keeps each phy whole and keeps the phys apart', () => {
  const merged = mergeWiphyDump([
    { cmd: NL80211_CMD_GET_WIPHY, attrs: new Map([[NL80211_ATTR_WIPHY, u32(0)], [NL80211_ATTR_WIPHY_NAME, new Uint8Array([0x70])]]) },
    { cmd: NL80211_CMD_GET_WIPHY, attrs: new Map([[NL80211_ATTR_WIPHY, u32(0)], [NL80211_ATTR_CIPHER_SUITES, u32(WLAN_CIPHER_SUITE_CCMP)]]) },
    { cmd: NL80211_CMD_GET_WIPHY, attrs: new Map([[NL80211_ATTR_WIPHY, u32(1)], [NL80211_ATTR_CIPHER_SUITES, u32(1)]]) },
    // No phy index: there is nothing to attribute it to, so it is dropped rather than guessed at.
    { cmd: NL80211_CMD_GET_WIPHY, attrs: new Map([[NL80211_ATTR_SUPPORTED_IFTYPES, new Uint8Array(0)]]) },
  ]);

  assert.deepEqual([...merged.keys()], [0, 1]);
  assert.deepEqual([...merged.get(0)!.keys()].sort((a, b) => a - b), [NL80211_ATTR_WIPHY, NL80211_ATTR_WIPHY_NAME, NL80211_ATTR_CIPHER_SUITES].sort((a, b) => a - b));
  assert.equal(merged.get(1)!.has(NL80211_ATTR_WIPHY_NAME), false);
});

test('the GET_WIPHY dump asks the kernel to split it', async () => {
  const kernel = new FakeKernel((request) => {
    if (request.type === GENL_ID_CTRL) return familyReply(request);
    return [fragment(request, 0, 'phy0', new Uint8Array(0)), doneFor(request)];
  });

  const nl = await Nl80211.connect(kernel);
  assert.equal(await nl.wiphyIndex('phy0'), 0);

  const dump = kernel.requests.at(-1)!;
  const attrs = parseAttributes(dump.payload.slice(4));
  assert.ok(attrs.has(NL80211_ATTR_SPLIT_WIPHY_DUMP), 'the dump must carry NL80211_ATTR_SPLIT_WIPHY_DUMP');
  assert.equal(attrs.get(NL80211_ATTR_SPLIT_WIPHY_DUMP)!.length, 0, 'it is a flag, so it carries no value');
});

test('capabilities are read across fragments, not from whichever arrives first', async () => {
  const kernel = new FakeKernel((request) => {
    if (request.type === GENL_ID_CTRL) return familyReply(request);
    return [
      // Fragment order follows the kernel's: the name comes first, with the interesting
      // attributes spread over the fragments after it. Reading only the first reply — what
      // this code used to do — finds the phy and reports it as supporting nothing.
      fragment(request, 0, 'phy0', new Uint8Array(0)),
      fragment(request, 0, 'phy0', attr(NL80211_ATTR_CIPHER_SUITES, u32(WLAN_CIPHER_SUITE_CCMP))),
      fragment(request, 0, 'phy0', iftypes(NL80211_IFTYPE_STATION, NL80211_IFTYPE_MONITOR)),
      fragment(request, 1, 'phy1', iftypes(NL80211_IFTYPE_STATION)),
      doneFor(request),
    ];
  });

  const nl = await Nl80211.connect(kernel);
  const caps = await nl.wiphyCapabilities('phy0');

  assert.equal(caps.index, 0);
  assert.deepEqual([...caps.supportedIftypes].sort(), [NL80211_IFTYPE_STATION, NL80211_IFTYPE_MONITOR].sort());
  assert.deepEqual(caps.cipherSuites, [WLAN_CIPHER_SUITE_CCMP]);

  const second = await nl.wiphyCapabilities('phy1');
  assert.equal(second.index, 1);
  assert.deepEqual(second.cipherSuites, []);
});

test('a phy the dump never mentions is named in the error', async () => {
  const kernel = new FakeKernel((request) => {
    if (request.type === GENL_ID_CTRL) return familyReply(request);
    return [fragment(request, 0, 'phy0', new Uint8Array(0)), doneFor(request)];
  });

  const nl = await Nl80211.connect(kernel);
  await assert.rejects(nl.wiphyIndex('phy9'), { message: 'no wiphy named phy9' });
});
