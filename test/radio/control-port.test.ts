// Which way EtherType 0x88B7 travels, and the fallback for a card that will not carry it over
// nl80211.
//
// The premise these tests encode is the kernel's own, quoted from
// `/usr/include/linux/nl80211.h` under NL80211_ATTR_CONTROL_PORT_OVER_NL80211: "If this
// attribute is missing, then legacy behavior of sending control port frames directly to the
// network interface is used." NL80211_ATTR_CONTROL_PORT_ETHERTYPE is independent of it, so a
// CONNECT without the flag still names 0x88B7 as the control-port EtherType — it just arrives
// and leaves on the netdev.
//
// Everything runs over `FakeKernel`, which answers only what a test scripts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FakeKernel,
  NLM_F_MULTI,
  ackFor,
  attr,
  bytes,
  doneFor,
  familyReply,
  genlPayload,
  nlmsg,
  u16,
  u32,
  type FakeRequest,
  NL80211_FAMILY_ID,
  GENL_ID_CTRL,
} from './fake-kernel.ts';
import {
  Nl80211,
  extFeatureIsSet,
  NL80211_CMD_GET_WIPHY,
  NL80211_CMD_NEW_INTERFACE,
  NL80211_CMD_CONNECT,
  NL80211_CMD_DISCONNECT,
  NL80211_CMD_NEW_KEY,
  NL80211_CMD_REGISTER_FRAME,
  NL80211_CMD_SET_STATION,
  NL80211_CMD_DEL_INTERFACE,
  NL80211_CMD_CONTROL_PORT_FRAME,
} from '../../src/radio/nl80211.ts';
import { LinuxStation, buildAssociationIe } from '../../src/radio/linux.ts';
import { RouteController } from '../../src/radio/rtnetlink.ts';
import { probeStationPath } from '../../src/radio/station-probe.ts';
import { parseMac } from '../../src/radio/mac.ts';
import { ETH_P_IPV4, ETH_P_LDN, type MacAddress } from '../../src/radio/driver.ts';

const NL80211_ATTR_WIPHY = 1;
const NL80211_ATTR_WIPHY_NAME = 2;
const NL80211_ATTR_IFINDEX = 3;
const NL80211_ATTR_MAC = 6;
const NL80211_ATTR_STATUS_CODE = 72;
const NL80211_ATTR_CONTROL_PORT_OVER_NL80211 = 264;
const NL80211_ATTR_EXT_FEATURES = 217;
const NL80211_CMD_GET_INTERFACE = 5;

const CONTROL_PORT_OVER_NL80211_BIT = 26;
const WIPHY_INDEX = 0;
const IFINDEX = 42;
const OUR_MAC = parseMac('02:00:00:00:00:09');
const HOST_MAC = parseMac('02:11:22:33:44:55');

function text(s: string): Uint8Array {
  return bytes(new TextEncoder().encode(s), new Uint8Array(1));
}

/** An ext-feature byte array with exactly `indexes` set, sized to hold the highest of them. */
function extFeatures(...indexes: number[]): Uint8Array {
  const out = new Uint8Array(Math.max(...indexes, 0) / 8 + 1);
  for (const i of indexes) out[i >> 3]! |= 1 << (i & 7);
  return out;
}

/**
 * A GET_WIPHY dump for one phy. `features` is the NL80211_ATTR_EXT_FEATURES array, or
 * `undefined` for a phy that does not send the attribute at all — which is a real shape, and
 * the one a card predating the feature gives.
 */
function wiphyDump(request: FakeRequest, phy: string, features: Uint8Array | undefined): Uint8Array[] {
  const attrs = [attr(NL80211_ATTR_WIPHY, u32(WIPHY_INDEX)), attr(NL80211_ATTR_WIPHY_NAME, text(phy))];
  if (features) attrs.push(attr(NL80211_ATTR_EXT_FEATURES, features));
  return [nlmsg(NL80211_FAMILY_ID, NLM_F_MULTI, request.seq, genlPayload(NL80211_CMD_GET_WIPHY, bytes(...attrs))), doneFor(request)];
}

function newInterfaceReply(request: FakeRequest): Uint8Array[] {
  const payload = genlPayload(
    NL80211_CMD_NEW_INTERFACE,
    bytes(attr(NL80211_ATTR_IFINDEX, u32(IFINDEX)), attr(NL80211_ATTR_MAC, OUR_MAC)),
  );
  return [nlmsg(NL80211_FAMILY_ID, 0, request.seq, payload), ackFor(request)];
}

/** The kernel's own CONNECT multicast event — sequence 0, which is how `netlink.ts` tells an
 * unsolicited notification from a reply. Status 0 and the host's address: an accepted join. */
function connectEvent(): Uint8Array {
  const payload = genlPayload(
    NL80211_CMD_CONNECT,
    bytes(attr(NL80211_ATTR_IFINDEX, u32(IFINDEX)), attr(NL80211_ATTR_STATUS_CODE, u16(0)), attr(NL80211_ATTR_MAC, HOST_MAC)),
  );
  return nlmsg(NL80211_FAMILY_ID, 0, 0, payload);
}

/** A card whose phy advertises `features`, and which accepts every command it is sent. */
function card(phy: string, features: Uint8Array | undefined): FakeKernel {
  return new FakeKernel((request) => {
    if (request.type === GENL_ID_CTRL) return familyReply(request);
    if (request.type !== NL80211_FAMILY_ID) return [ackFor(request)]; // rtnetlink
    const cmd = request.payload[0] ?? 0;
    switch (cmd) {
      case NL80211_CMD_GET_WIPHY:
        return wiphyDump(request, phy, features);
      case NL80211_CMD_GET_INTERFACE:
        return [doneFor(request)];
      case NL80211_CMD_NEW_INTERFACE:
        return newInterfaceReply(request);
      case NL80211_CMD_CONNECT:
        return [ackFor(request), connectEvent()];
      case NL80211_CMD_DISCONNECT:
      case NL80211_CMD_NEW_KEY:
      case NL80211_CMD_REGISTER_FRAME:
      case NL80211_CMD_SET_STATION:
      case NL80211_CMD_DEL_INTERFACE:
      case NL80211_CMD_CONTROL_PORT_FRAME:
        return [ackFor(request)];
      default:
        return [];
    }
  });
}

/** The attribute types in one nl80211 request body, in the order they were written. */
function attributeTypes(payload: Uint8Array): number[] {
  const out: number[] = [];
  const view = new DataView(payload.buffer, payload.byteOffset, payload.length);
  let offset = 4; // past the genlmsghdr
  while (offset + 4 <= payload.length) {
    const len = view.getUint16(offset, true);
    if (len < 4) break;
    out.push(view.getUint16(offset + 2, true));
    offset += (len + 3) & ~3;
  }
  return out;
}

function connectBody(kernel: FakeKernel): Uint8Array {
  const found = kernel.requests.find((r) => r.type === NL80211_FAMILY_ID && r.payload[0] === NL80211_CMD_CONNECT);
  assert.ok(found, 'no CONNECT was sent');
  return found!.payload;
}

async function connectWith(transport: 'nl80211' | 'netdev'): Promise<Uint8Array> {
  const kernel = card('phy0', undefined);
  const nl = await Nl80211.connect(kernel);
  await nl.connectRequest(IFINDEX, new TextEncoder().encode('lobby'), 2412, undefined, buildAssociationIe(), transport);
  return connectBody(kernel);
}

test('extFeatureIsSet reads the bit the header describes, and not its neighbours', () => {
  // "bit index 0 is located at bit 0 of byte 0" — so index 26 is bit 2 of byte 3. An
  // off-by-one here would silently put a good card on the untried path, or the reverse.
  assert.equal(extFeatureIsSet(extFeatures(26), 26), true);
  assert.equal(extFeatureIsSet(extFeatures(25), 26), false);
  assert.equal(extFeatureIsSet(extFeatures(27), 26), false);
  assert.deepEqual([...extFeatures(26)], [0, 0, 0, 0b100]);

  // A phy that sends no array, or a shorter one than the bit needs, does not have the feature.
  assert.equal(extFeatureIsSet(undefined, 26), false);
  assert.equal(extFeatureIsSet(new Uint8Array(2), 26), false);
});

test('a phy advertising the ext-feature bit reads as the nl80211 control port', async () => {
  const nl = await Nl80211.connect(card('phy0', extFeatures(CONTROL_PORT_OVER_NL80211_BIT)));
  assert.equal((await nl.wiphyCapabilities('phy0')).controlPort, 'nl80211');
});

test('a phy without it reads as the netdev control port, whether the array is short or absent', async () => {
  const withOthers = await Nl80211.connect(card('phy0', extFeatures(2, 25, 27)));
  assert.equal((await withOthers.wiphyCapabilities('phy0')).controlPort, 'netdev');

  const withNone = await Nl80211.connect(card('phy0', undefined));
  assert.equal((await withNone.wiphyCapabilities('phy0')).controlPort, 'netdev');
});

test('the nl80211 CONNECT carries exactly the attributes the proven path has always sent', async () => {
  const NL80211_ATTR_IFINDEX_ = 3,
    NL80211_ATTR_MAC_ = 6,
    NL80211_ATTR_IE = 42,
    NL80211_ATTR_SSID = 52,
    NL80211_ATTR_AUTH_TYPE = 53,
    NL80211_ATTR_CONTROL_PORT = 68,
    NL80211_ATTR_PRIVACY = 70,
    NL80211_ATTR_CIPHER_SUITES_PAIRWISE = 73,
    NL80211_ATTR_CIPHER_SUITE_GROUP = 74,
    NL80211_ATTR_AKM_SUITES = 76,
    NL80211_ATTR_CONTROL_PORT_ETHERTYPE = 102,
    NL80211_ATTR_SOCKET_OWNER = 204,
    NL80211_ATTR_WIPHY_FREQ = 38;

  assert.deepEqual(attributeTypes(await connectWith('nl80211')), [
    NL80211_ATTR_IFINDEX_,
    NL80211_ATTR_SSID,
    NL80211_ATTR_WIPHY_FREQ,
    NL80211_ATTR_AUTH_TYPE,
    NL80211_ATTR_CONTROL_PORT,
    NL80211_ATTR_CONTROL_PORT_ETHERTYPE,
    NL80211_ATTR_CONTROL_PORT_OVER_NL80211,
    NL80211_ATTR_SOCKET_OWNER,
    NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
    NL80211_ATTR_CIPHER_SUITE_GROUP,
    NL80211_ATTR_AKM_SUITES,
    NL80211_ATTR_IE,
    NL80211_ATTR_PRIVACY,
  ]);
  // No BSSID was pinned, so NL80211_ATTR_MAC must not appear at all.
  assert.ok(!attributeTypes(await connectWith('nl80211')).includes(NL80211_ATTR_MAC_));
});

test('the netdev CONNECT is the same request with only the one flag removed', async () => {
  const overNl80211 = await connectWith('nl80211');
  const overNetdev = await connectWith('netdev');

  // The flag is a bare 4-byte attribute, so dropping it must shorten the body by exactly that
  // and change nothing else — CONTROL_PORT and CONTROL_PORT_ETHERTYPE included.
  assert.equal(overNl80211.length - overNetdev.length, 4);
  assert.deepEqual(
    attributeTypes(overNl80211).filter((t) => t !== NL80211_ATTR_CONTROL_PORT_OVER_NL80211),
    attributeTypes(overNetdev),
  );
  assert.ok(attributeTypes(overNetdev).includes(68), 'NL80211_ATTR_CONTROL_PORT must stay');
  assert.ok(attributeTypes(overNetdev).includes(102), 'NL80211_ATTR_CONTROL_PORT_ETHERTYPE must stay');
});

/** Everything a `LinuxStation` needs that is not the phy: one fake kernel, two netlink sockets. */
async function station(transport: 'nl80211' | 'netdev'): Promise<{ kernel: FakeKernel; station: LinuxStation; packetHandle: number }> {
  const kernel = card('phy0', undefined);
  const nl = await Nl80211.connect(kernel);
  const route = await RouteController.connect(kernel);
  // No quirks: `power-save-off` shells out to `iw` and `stale-vif-cleanup` dumps interfaces,
  // and neither has anything to do with the control port.
  const linux = new LinuxStation(kernel, nl, route, WIPHY_INDEX, { quirks: [] }, transport);
  await linux.associate({ ssid: new TextEncoder().encode('lobby'), channel: 1 });
  // nl80211 is handle 1 and rtnetlink handle 2, so the AF_PACKET socket `associate` binds is 3.
  return { kernel, station: linux, packetHandle: 3 };
}

/** One Ethernet frame, as `onDataFrame` would receive it off the AF_PACKET socket. */
function ethernet(target: MacAddress, source: MacAddress, etherType: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(14 + payload.length);
  out.set(target, 0);
  out.set(source, 6);
  new DataView(out.buffer).setUint16(12, etherType, false);
  out.set(payload, 14);
  return out;
}

async function firstFrame(linux: LinuxStation): Promise<{ etherType: number; payload: Uint8Array } | undefined> {
  for await (const frame of linux.frames()) return { etherType: frame.etherType, payload: frame.payload };
  return undefined;
}

test('on the nl80211 path a control-port frame goes out as NL80211_CMD_CONTROL_PORT_FRAME', async () => {
  const { kernel, station: linux } = await station('nl80211');
  try {
    await linux.send({ source: OUR_MAC, target: HOST_MAC, etherType: ETH_P_LDN, payload: new Uint8Array([1, 2, 3, 4]) });

    const sent = kernel.requests.filter((r) => r.type === NL80211_FAMILY_ID).map((r) => r.payload[0]);
    assert.ok(sent.includes(NL80211_CMD_CONTROL_PORT_FRAME));
    // And nothing was written to the AF_PACKET socket.
    assert.equal(kernel.sends.filter((s) => s.handle === 3).length, 0);
  } finally {
    await linux.close();
  }
});

test('on the netdev path the same frame goes out the AF_PACKET socket, and nl80211 never sees it', async () => {
  const { kernel, station: linux, packetHandle } = await station('netdev');
  try {
    await linux.send({ source: OUR_MAC, target: HOST_MAC, etherType: ETH_P_LDN, payload: new Uint8Array([1, 2, 3, 4]) });

    const sent = kernel.requests.filter((r) => r.type === NL80211_FAMILY_ID).map((r) => r.payload[0]);
    assert.ok(!sent.includes(NL80211_CMD_CONTROL_PORT_FRAME), 'the fallback must not use the netlink transport');

    const frames = kernel.sends.filter((s) => s.handle === packetHandle);
    assert.equal(frames.length, 1);
    assert.deepEqual([...frames[0]!.bytes], [...ethernet(HOST_MAC, OUR_MAC, ETH_P_LDN, new Uint8Array([1, 2, 3, 4]))]);
  } finally {
    await linux.close();
  }
});

test('on the netdev path a control-port frame arriving on the netdev is read as one', async () => {
  const { kernel, station: linux, packetHandle } = await station('netdev');
  try {
    const arrived = firstFrame(linux);
    kernel.deliver(packetHandle, ethernet(OUR_MAC, HOST_MAC, ETH_P_LDN, new Uint8Array([9, 9])));

    assert.deepEqual(await arrived, { etherType: ETH_P_LDN, payload: new Uint8Array([9, 9]) });
  } finally {
    await linux.close();
  }
});

test('the netdev path does not hand us back our own transmissions as inbound frames', async () => {
  const { kernel, station: linux, packetHandle } = await station('netdev');
  try {
    const arrived = firstFrame(linux);
    // An ETH_P_ALL socket sees outgoing frames too, so a send comes straight back. The echo of
    // a control-port frame is ours and must be dropped; a real one from the console is not.
    kernel.deliver(packetHandle, ethernet(HOST_MAC, OUR_MAC, ETH_P_LDN, new Uint8Array([7])));
    kernel.deliver(packetHandle, ethernet(OUR_MAC, HOST_MAC, ETH_P_LDN, new Uint8Array([8])));

    assert.deepEqual(await arrived, { etherType: ETH_P_LDN, payload: new Uint8Array([8]) });
  } finally {
    await linux.close();
  }
});

test('the echo guard is confined to the control port: our own IPv4 frames still come back', async () => {
  // The IPv4 loopback has always happened and whatever reads `frames()` already copes with it.
  // Widening the guard to every EtherType would be a change to the proven path, so it is not.
  const { kernel, station: linux, packetHandle } = await station('nl80211');
  try {
    const arrived = firstFrame(linux);
    kernel.deliver(packetHandle, ethernet(HOST_MAC, OUR_MAC, ETH_P_IPV4, new Uint8Array([5])));

    assert.deepEqual(await arrived, { etherType: ETH_P_IPV4, payload: new Uint8Array([5]) });
  } finally {
    await linux.close();
  }
});

test('the station probe names the nl80211 path and sends the flag when the phy advertises it', async () => {
  const kernel = card('phy0', extFeatures(CONTROL_PORT_OVER_NL80211_BIT));
  const report = await probeStationPath('phy0', kernel);

  assert.equal(report.controlPort, 'nl80211');
  assert.ok(attributeTypes(connectBody(kernel)).includes(NL80211_ATTR_CONTROL_PORT_OVER_NL80211));
  assert.match(report.verdict, /accepted every step/);
  assert.ok(!/ever been run on/.test(report.verdict), 'the proven path must not be reported as untried');
});

test('the station probe drops the flag, says so, and warns the fallback is untried', async () => {
  const kernel = card('phy0', undefined);
  const report = await probeStationPath('phy0', kernel);

  assert.equal(report.controlPort, 'netdev');
  assert.ok(!attributeTypes(connectBody(kernel)).includes(NL80211_ATTR_CONTROL_PORT_OVER_NL80211));

  // Every step still passes — the card took the request — but the verdict must not read as
  // "this works", and it must name the two blockers this probe cannot check.
  assert.deepEqual(report.steps.map((s) => s.verdict), ['ok', 'ok', 'ok', 'ok', 'ok']);
  assert.match(report.verdict, /no card has ever been run on/);
  assert.match(report.verdict, /monitor interface/);
  assert.match(report.verdict, /CCMP key/);
});
