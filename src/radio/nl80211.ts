/**
 * The nl80211 commands the Linux driver needs, and nothing else: no AP-mode commands
 * (START_AP, STOP_AP, NEW_STATION, SET_KEY, host-side SET_STATION), because this seam never
 * hosts — it only ever joins a console's Union Circle.
 */

import { trace } from '../log.ts';
import { ETH_P_LDN, type MacAddress } from './driver.ts';
import { formatMac, macFromBytes } from './mac.ts';
import { NlaBuilder, parseAttributes, getU16, getU32, getBytes, getString } from './nla.ts';
import { NetlinkSocket, NETLINK_GENERIC } from './netlink.ts';
import { resolveFamily, genlRequest, type GenlMessage } from './genl.ts';
import type { SocketProvider } from './socket-provider.ts';

export const NL80211_CMD_GET_WIPHY = 1;
export const NL80211_CMD_GET_INTERFACE = 5;
export const NL80211_CMD_NEW_INTERFACE = 7;
export const NL80211_CMD_DEL_INTERFACE = 8;
export const NL80211_CMD_NEW_KEY = 11;
export const NL80211_CMD_SET_STATION = 18;
export const NL80211_CMD_DEL_STATION = 20;
export const NL80211_CMD_CONNECT = 46;
export const NL80211_CMD_DISCONNECT = 48;
export const NL80211_CMD_REGISTER_FRAME = 58;
export const NL80211_CMD_FRAME = 59;
export const NL80211_CMD_SET_CHANNEL = 65;
export const NL80211_CMD_SET_POWER_SAVE = 61;
export const NL80211_CMD_CONTROL_PORT_FRAME = 129;

/** So a failed request says which command failed, not only which errno came back. */
const COMMAND_NAMES = new Map<number, string>([
  [NL80211_CMD_GET_WIPHY, 'NL80211_CMD_GET_WIPHY'],
  [NL80211_CMD_GET_INTERFACE, 'NL80211_CMD_GET_INTERFACE'],
  [NL80211_CMD_NEW_INTERFACE, 'NL80211_CMD_NEW_INTERFACE'],
  [NL80211_CMD_DEL_INTERFACE, 'NL80211_CMD_DEL_INTERFACE'],
  [NL80211_CMD_NEW_KEY, 'NL80211_CMD_NEW_KEY'],
  [NL80211_CMD_SET_STATION, 'NL80211_CMD_SET_STATION'],
  [NL80211_CMD_DEL_STATION, 'NL80211_CMD_DEL_STATION'],
  [NL80211_CMD_CONNECT, 'NL80211_CMD_CONNECT'],
  [NL80211_CMD_DISCONNECT, 'NL80211_CMD_DISCONNECT'],
  [NL80211_CMD_REGISTER_FRAME, 'NL80211_CMD_REGISTER_FRAME'],
  [NL80211_CMD_FRAME, 'NL80211_CMD_FRAME'],
  [NL80211_CMD_SET_CHANNEL, 'NL80211_CMD_SET_CHANNEL'],
  [NL80211_CMD_SET_POWER_SAVE, 'NL80211_CMD_SET_POWER_SAVE'],
  [NL80211_CMD_CONTROL_PORT_FRAME, 'NL80211_CMD_CONTROL_PORT_FRAME'],
]);

function commandName(cmd: number): string {
  return COMMAND_NAMES.get(cmd) ?? `nl80211 command ${cmd}`;
}

const NL80211_ATTR_WIPHY = 1;
const NL80211_ATTR_WIPHY_NAME = 2;
const NL80211_ATTR_IFINDEX = 3;
const NL80211_ATTR_IFNAME = 4;
const NL80211_ATTR_IFTYPE = 5;
const NL80211_ATTR_MAC = 6;
const NL80211_ATTR_MNTR_FLAGS = 23;
const NL80211_ATTR_WIPHY_FREQ = 38;
const NL80211_ATTR_FRAME = 51;
const NL80211_ATTR_SSID = 52;
const NL80211_ATTR_AUTH_TYPE = 53;
const NL80211_ATTR_REASON_CODE = 54;
const NL80211_ATTR_STATUS_CODE = 72;
const NL80211_ATTR_IE = 42;
const NL80211_ATTR_STA_FLAGS2 = 67;
const NL80211_ATTR_CONTROL_PORT = 68;
const NL80211_ATTR_PRIVACY = 70;
const NL80211_ATTR_CIPHER_SUITES_PAIRWISE = 73;
const NL80211_ATTR_CIPHER_SUITE_GROUP = 74;
const NL80211_ATTR_AKM_SUITES = 76;
const NL80211_ATTR_KEY = 80;
const NL80211_ATTR_FRAME_TYPE = 101;
const NL80211_ATTR_FRAME_MATCH = 91;
const NL80211_ATTR_CONTROL_PORT_ETHERTYPE = 102;
const NL80211_ATTR_CONTROL_PORT_OVER_NL80211 = 264;
const NL80211_ATTR_SOCKET_OWNER = 204;
const NL80211_ATTR_PS_STATE = 93;
const NL80211_ATTR_SPLIT_WIPHY_DUMP = 174;
const NL80211_ATTR_EXT_FEATURES = 217;

/**
 * `NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211`'s index in
 * `enum nl80211_ext_feature_index` (26, counted in `/usr/include/linux/nl80211.h`). These are
 * uapi enum values, so the number is ABI and does not move between kernels.
 */
const NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211 = 26;

/**
 * Where a card's control-port frames (EtherType 0x88B7, for us) travel.
 *
 * `nl80211` is the proven path and the only one that has ever run: the frames go over the
 * netlink socket as NL80211_CMD_CONTROL_PORT_FRAME, in both directions.
 *
 * `netdev` is cfg80211's older behaviour, which the uapi header still documents as the
 * default: "If this attribute is missing, then legacy behavior of sending control port frames
 * directly to the network interface is used." NL80211_ATTR_CONTROL_PORT_ETHERTYPE is honoured
 * either way — it is what the kernel compares against to decide a frame *is* a control-port
 * frame — so a driver that refuses NL80211_ATTR_CONTROL_PORT_OVER_NL80211 can still carry
 * 0x88B7, on an AF_PACKET socket bound to the station vif. That is the path wpa_supplicant's
 * `l2_packet` used before this flag existed.
 */
export type ControlPortTransport = 'nl80211' | 'netdev';

/**
 * Reads one bit out of NL80211_ATTR_EXT_FEATURES. The header fixes the ordering: "The bit
 * index is ordered starting at the least-significant bit of the first byte in the array, ie.
 * bit index 0 is located at bit 0 of byte 0." A phy that does not advertise the attribute at
 * all, or whose array is too short to reach the bit, does not have the feature.
 */
export function extFeatureIsSet(features: Uint8Array | undefined, index: number): boolean {
  if (!features) return false;
  const byte = features[index >> 3];
  if (byte === undefined) return false;
  return (byte & (1 << (index & 7))) !== 0;
}

const NL80211_KEY_DATA = 1;
const NL80211_KEY_IDX = 2;
const NL80211_KEY_CIPHER = 3;
const NL80211_KEY_SEQ = 4;

export const NL80211_IFTYPE_STATION = 2;
export const NL80211_IFTYPE_MONITOR = 6;

/** The iftypes worth naming in a report; anything else is printed as its number. */
export const IFTYPE_NAMES = new Map<number, string>([
  [1, 'ad-hoc'],
  [NL80211_IFTYPE_STATION, 'station'],
  [3, 'AP'],
  [NL80211_IFTYPE_MONITOR, 'monitor'],
  [7, 'mesh'],
  [8, 'P2P-client'],
  [9, 'P2P-GO'],
]);

const NL80211_ATTR_SUPPORTED_IFTYPES = 32;
const NL80211_ATTR_CIPHER_SUITES = 57;

const NL80211_MNTR_FLAG_OTHER_BSS = 4;
const NL80211_STA_FLAG_AUTHORIZED = 1;
const NL80211_AUTHTYPE_OPEN_SYSTEM = 0;

const WLAN_CIPHER_SUITE_CCMP = 0x000f_ac04;
const WLAN_AKM_SUITE_PSK = 0x000f_ac02;

const IEEE80211_FTYPE_MGMT = 0;
export const IEEE80211_STYPE_ACTION = 13;

export interface ConnectResult {
  status: number;
  hostAddress: MacAddress | undefined;
}

export type StationEvent =
  | { kind: 'controlPort'; from: MacAddress; data: Uint8Array }
  | { kind: 'frame'; from: MacAddress; frequency: number | undefined; body: Uint8Array }
  | { kind: 'disconnected'; reason: number | undefined };

/** One phy's capabilities, read from a single NL80211_CMD_GET_WIPHY reply. */
export interface WiphyCapabilities {
  index: number;
  supportedIftypes: ReadonlySet<number>;
  cipherSuites: readonly number[];
  /**
   * Which control-port path this card can take, read from the phy's own ext-feature bits.
   *
   * This is the same test cfg80211 applies: `validate_pae_over_nl80211()` answers EOPNOTSUPP
   * to a CONNECT carrying NL80211_ATTR_CONTROL_PORT_OVER_NL80211 unless
   * `NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211` is set on the wiphy. Asking the phy up
   * front rather than sending the flag and reading the refusal keeps the two apart: a CONNECT
   * can also be refused for a bad channel or a malformed IE, and retrying those without the
   * flag would put a card that is perfectly capable of nl80211 onto the unproven path.
   */
  controlPort: ControlPortTransport;
}

/** One interface that already exists on a phy, from an NL80211_CMD_GET_INTERFACE dump. */
export interface ExistingInterface {
  ifindex: number;
  ifname: string;
  iftype: number;
  wiphy: number;
  /** The frequency it is parked on, when it has one — a station vif that is associated does. */
  freqMhz: number | undefined;
}

type Route = { kind: 'once'; cmd: number; resolve: (m: GenlMessage) => void } | { kind: 'stream'; sink: (e: StationEvent) => void };

/** Demultiplexes nl80211's "mlme" multicast events by NL80211_ATTR_IFINDEX, since several
 * vifs share one genl socket (one shared socket per daemon, same as ns2jb's own Factory). */
class EventRouter {
  private routes = new Map<number, Route>();

  /**
   * Resolves on the next event for `ifindex` whose command is `cmd`, ignoring any
   * other event that arrives first.
   *
   * The filter is the whole point. Several unrelated events can arrive on this
   * ifindex before the one being awaited, and most of them carry an ATTR_MAC but
   * no ATTR_STATUS_CODE — so taking "the next event" made a successful CONNECT
   * read as `status=1` (a missing status defaults to failure) with a host address
   * present. The reference loops until it sees CMD_CONNECT for exactly this reason.
   */
  registerOnce(ifindex: number, cmd: number): Promise<GenlMessage> {
    return new Promise((resolve) => this.routes.set(ifindex, { kind: 'once', cmd, resolve }));
  }

  registerStream(ifindex: number, sink: (e: StationEvent) => void): void {
    this.routes.set(ifindex, { kind: 'stream', sink });
  }

  unregister(ifindex: number): void {
    this.routes.delete(ifindex);
  }

  dispatch(msg: GenlMessage): void {
    const ifindex = getU32(msg.attrs, NL80211_ATTR_IFINDEX);
    if (ifindex === undefined) return;
    const route = this.routes.get(ifindex);
    if (!route) return;

    if (route.kind === 'once') {
      if (msg.cmd !== route.cmd) return; // not the event being awaited: keep waiting
      this.routes.delete(ifindex);
      route.resolve(msg);
      return;
    }

    if (msg.cmd === NL80211_CMD_CONTROL_PORT_FRAME) {
      const fromBytes = getBytes(msg.attrs, NL80211_ATTR_MAC);
      const data = getBytes(msg.attrs, NL80211_ATTR_FRAME) ?? new Uint8Array(0);
      route.sink({ kind: 'controlPort', from: fromBytes ? macFromBytes(fromBytes) : (new Uint8Array(6) as MacAddress), data });
    } else if (msg.cmd === NL80211_CMD_FRAME) {
      // The whole raw 802.11 management frame (24-byte MAC header included), registered via
      // `registerFrame()`: an Action frame here is LDN advertisement/signalling traffic
      // `@sv-chain/ldn` needs, not something this driver should interpret.
      const frame = getBytes(msg.attrs, NL80211_ATTR_FRAME);
      if (frame && frame.length >= 24) {
        route.sink({
          kind: 'frame',
          from: macFromBytes(frame, 10),
          frequency: getU32(msg.attrs, NL80211_ATTR_WIPHY_FREQ),
          body: frame.slice(24),
        });
      }
    } else if (msg.cmd === NL80211_CMD_DISCONNECT || msg.cmd === NL80211_CMD_DEL_STATION) {
      route.sink({ kind: 'disconnected', reason: getU16(msg.attrs, NL80211_ATTR_REASON_CODE) });
    }
  }
}

export class Nl80211 {
  private readonly sock: NetlinkSocket;
  private readonly family: number;
  private readonly router: EventRouter;

  private constructor(sock: NetlinkSocket, family: number, router: EventRouter) {
    this.sock = sock;
    this.family = family;
    this.router = router;
  }

  static async connect(client: SocketProvider): Promise<Nl80211> {
    const sock = await NetlinkSocket.connect(client, NETLINK_GENERIC);
    const { familyId, groups } = await resolveFamily(sock, 'nl80211');

    const router = new EventRouter();
    sock.forwardEvents((msg) => {
      const cmd = msg.payload[0] ?? 0;
      const attrs = msg.payload.length > 4 ? parseAttributes(msg.payload.slice(4)) : new Map();
      router.dispatch({ cmd, attrs });
    });

    const mlme = groups.get('mlme');
    if (mlme !== undefined) await sock.addMembership(mlme);

    return new Nl80211(sock, familyId, router);
  }

  private request(cmd: number, body: NlaBuilder): Promise<GenlMessage[]> {
    return genlRequest(this.sock, this.family, cmd, body, false, commandName(cmd));
  }

  private dump(cmd: number, body: NlaBuilder): Promise<GenlMessage[]> {
    return genlRequest(this.sock, this.family, cmd, body, true, `${commandName(cmd)} (dump)`);
  }

  /**
   * One GET_WIPHY dump, with each phy's fragments merged back together.
   *
   * The request carries NL80211_ATTR_SPLIT_WIPHY_DUMP, which is what `iw` and
   * wpa_supplicant set. Without it the kernel has to fit a phy's whole description into one
   * netlink message, and a card advertising 2.4 + 5 + 6 GHz channel lists with HE/EHT data
   * does not fit — the phy is then truncated or dropped, so a perfectly good card reads as
   * "no wiphy named phyN" or fails with EMSGSIZE.
   *
   * With the flag the kernel emits one phy as several messages instead, each carrying
   * NL80211_ATTR_WIPHY (the index) and NL80211_ATTR_WIPHY_NAME, which is what they are
   * grouped by here.
   */
  private async dumpWiphys(): Promise<Map<number, Map<number, Uint8Array>>> {
    const replies = await this.dump(NL80211_CMD_GET_WIPHY, new NlaBuilder().flag(NL80211_ATTR_SPLIT_WIPHY_DUMP));
    return mergeWiphyDump(replies);
  }

  private async findWiphy(phyName: string): Promise<{ index: number; attrs: Map<number, Uint8Array> }> {
    for (const [index, attrs] of await this.dumpWiphys()) {
      const name = attrs.get(NL80211_ATTR_WIPHY_NAME);
      if (name && new TextDecoder().decode(name).replace(/\0+$/, '') === phyName) return { index, attrs };
    }
    throw new Error(`no wiphy named ${phyName}`);
  }

  /** `/sys/class/ieee80211/phyN` names only; this resolves one to its wiphy index. */
  async wiphyIndex(phyName: string): Promise<number> {
    return (await this.findWiphy(phyName)).index;
  }

  /** `/sys/class/ieee80211/phyN` names only; reads the phy's structural capabilities (see
   * `WiphyCapabilities`'s own comment for what this can and cannot tell you). */
  async wiphyCapabilities(phyName: string): Promise<WiphyCapabilities> {
    const { index, attrs } = await this.findWiphy(phyName);

    const supportedIftypes = new Set<number>();
    const iftypesRaw = attrs.get(NL80211_ATTR_SUPPORTED_IFTYPES);
    if (iftypesRaw) for (const id of parseAttributes(iftypesRaw).keys()) supportedIftypes.add(id);

    const cipherSuites: number[] = [];
    const ciphersRaw = attrs.get(NL80211_ATTR_CIPHER_SUITES);
    if (ciphersRaw) {
      const view = new DataView(ciphersRaw.buffer, ciphersRaw.byteOffset);
      for (let i = 0; i + 4 <= ciphersRaw.length; i += 4) cipherSuites.push(view.getUint32(i, true));
    }

    const controlPort: ControlPortTransport = extFeatureIsSet(
      attrs.get(NL80211_ATTR_EXT_FEATURES),
      NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211,
    )
      ? 'nl80211'
      : 'netdev';

    return { index, supportedIftypes, cipherSuites, controlPort };
  }

  /**
   * Every interface that already exists, across all phys. `sv-chain doctor` uses it to say
   * "wlan0 is up on this card" rather than leaving a stranger with a bare EBUSY from
   * NEW_INTERFACE — an ordinary Wi-Fi connection on the same card is the likeliest reason a
   * run fails on a machine that is otherwise fine.
   */
  async listInterfaces(): Promise<ExistingInterface[]> {
    const replies = await this.dump(NL80211_CMD_GET_INTERFACE, new NlaBuilder());
    const out: ExistingInterface[] = [];
    for (const reply of replies) {
      const ifindex = getU32(reply.attrs, NL80211_ATTR_IFINDEX);
      const wiphy = getU32(reply.attrs, NL80211_ATTR_WIPHY);
      const ifname = getString(reply.attrs, NL80211_ATTR_IFNAME);
      if (ifindex === undefined || wiphy === undefined || ifname === undefined) continue;
      out.push({
        ifindex,
        ifname,
        iftype: getU32(reply.attrs, NL80211_ATTR_IFTYPE) ?? 0,
        wiphy,
        freqMhz: getU32(reply.attrs, NL80211_ATTR_WIPHY_FREQ),
      });
    }
    return out;
  }

  /** Creates a vif and returns (ifindex, hardware address). `monitor` sets
   * NL80211_MNTR_FLAG_OTHER_BSS so scanning sees every BSSID, not only an associated one. */
  async newInterface(
    wiphy: number,
    ifname: string,
    iftype: number,
    monitor: boolean,
  ): Promise<{ ifindex: number; address: MacAddress }> {
    const body = new NlaBuilder().u32(NL80211_ATTR_WIPHY, wiphy).string(NL80211_ATTR_IFNAME, ifname).u32(NL80211_ATTR_IFTYPE, iftype);
    if (monitor) {
      const flags = new NlaBuilder().flag(NL80211_MNTR_FLAG_OTHER_BSS);
      body.nested(NL80211_ATTR_MNTR_FLAGS, flags);
    }

    const replies = await this.request(NL80211_CMD_NEW_INTERFACE, body);
    const reply = replies[0];
    if (!reply) throw new Error('NEW_INTERFACE had no reply');
    const ifindex = getU32(reply.attrs, NL80211_ATTR_IFINDEX);
    const addressBytes = getBytes(reply.attrs, NL80211_ATTR_MAC);
    if (ifindex === undefined || !addressBytes) throw new Error('NEW_INTERFACE reply was incomplete');
    const address = macFromBytes(addressBytes);
    // The console's constant id for us is derived from this address, and it refuses a join with
    // status 10 when a *different* constant id already holds our variable id — so an address that
    // moves between runs collides with the station our own previous run left in its table.
    trace({ rec: 'vif', state: 'created', ifindex, ifname, iftype, monitor, address: formatMac(address) });
    return { ifindex, address };
  }

  async delInterface(ifindex: number): Promise<void> {
    await this.request(NL80211_CMD_DEL_INTERFACE, new NlaBuilder().u32(NL80211_ATTR_IFINDEX, ifindex));
    trace({ rec: 'vif', state: 'removed', ifindex });
  }

  async setChannel(ifindex: number, freqMhz: number): Promise<void> {
    await this.request(
      NL80211_CMD_SET_CHANNEL,
      new NlaBuilder().u32(NL80211_ATTR_IFINDEX, ifindex).u32(NL80211_ATTR_WIPHY_FREQ, freqMhz),
    );
    trace({ rec: 'vif', state: 'channel-set', ifindex, freqMhz });
  }

  async registerFrame(ifindex: number, stype: number): Promise<void> {
    const frameType = (stype << 4) | (IEEE80211_FTYPE_MGMT << 2);
    await this.request(
      NL80211_CMD_REGISTER_FRAME,
      new NlaBuilder()
        .u32(NL80211_ATTR_IFINDEX, ifindex)
        .u16(NL80211_ATTR_FRAME_TYPE, frameType)
        .bytes(NL80211_ATTR_FRAME_MATCH, new Uint8Array(0)),
    );
  }

  /** rtw88 and similar drivers start a managed vif dozing, which pins the link at beacon
   * cadence (~11-15 exchanges/s) until this is turned off. */
  async setPowerSave(ifindex: number, enabled: boolean): Promise<void> {
    await this.request(
      NL80211_CMD_SET_POWER_SAVE,
      new NlaBuilder().u32(NL80211_ATTR_IFINDEX, ifindex).u32(NL80211_ATTR_PS_STATE, enabled ? 1 : 0),
    );
  }

  /**
   * Issues NL80211_CMD_CONNECT and returns when the kernel has accepted the attributes —
   * nothing more. It does NOT say the console answered; `connect()` is what waits for that.
   *
   * Split out so `sv-chain doctor` can ask the one question the ack alone answers: does this
   * driver accept the attribute set a real join uses? That is the softmac/FullMAC dividing
   * line — a FullMAC card refuses CONTROL_PORT_OVER_NL80211 here, with EOPNOTSUPP and an
   * ext-ack sentence naming the attribute, long before any association could be attempted.
   *
   * `transport` decides whether that one flag goes out at all. NL80211_ATTR_CONTROL_PORT and
   * NL80211_ATTR_CONTROL_PORT_ETHERTYPE are set either way: the first says userspace owns the
   * 802.1X port, the second says which EtherType the port carries, and neither depends on the
   * third. With `'nl80211'` the bytes are exactly what the proven path has always sent.
   */
  async connectRequest(
    ifindex: number,
    ssid: Uint8Array,
    freqMhz: number,
    bssid: MacAddress | undefined,
    ie: Uint8Array,
    transport: ControlPortTransport,
  ): Promise<void> {
    const body = new NlaBuilder()
      .u32(NL80211_ATTR_IFINDEX, ifindex)
      .bytes(NL80211_ATTR_SSID, ssid)
      .u32(NL80211_ATTR_WIPHY_FREQ, freqMhz)
      .u32(NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_OPEN_SYSTEM)
      .flag(NL80211_ATTR_CONTROL_PORT)
      .u16(NL80211_ATTR_CONTROL_PORT_ETHERTYPE, ETH_P_LDN);
    if (transport === 'nl80211') body.flag(NL80211_ATTR_CONTROL_PORT_OVER_NL80211);
    body
      .flag(NL80211_ATTR_SOCKET_OWNER)
      .u32(NL80211_ATTR_CIPHER_SUITES_PAIRWISE, WLAN_CIPHER_SUITE_CCMP)
      .u32(NL80211_ATTR_CIPHER_SUITE_GROUP, WLAN_CIPHER_SUITE_CCMP)
      .u32(NL80211_ATTR_AKM_SUITES, WLAN_AKM_SUITE_PSK)
      .bytes(NL80211_ATTR_IE, ie)
      .flag(NL80211_ATTR_PRIVACY);
    if (bssid) body.bytes(NL80211_ATTR_MAC, bssid);
    await this.request(NL80211_CMD_CONNECT, body);
  }

  /** Issues NL80211_CMD_CONNECT and waits (up to `timeoutMs`) for the kernel's own
   * NL80211_CMD_CONNECT multicast event, which carries the real outcome — the request's ack
   * only confirms the kernel accepted the attributes, not that the console answered. */
  async connect(
    ifindex: number,
    ssid: Uint8Array,
    freqMhz: number,
    bssid: MacAddress | undefined,
    ie: Uint8Array,
    timeoutMs: number,
    transport: ControlPortTransport,
  ): Promise<ConnectResult> {
    const eventPromise = this.router.registerOnce(ifindex, NL80211_CMD_CONNECT);

    try {
      await this.connectRequest(ifindex, ssid, freqMhz, bssid, ie, transport);
    } catch (e) {
      this.router.unregister(ifindex);
      throw e;
    }

    const msg = await withTimeout(eventPromise, timeoutMs, () => this.router.unregister(ifindex));
    const status = getU16(msg.attrs, NL80211_ATTR_STATUS_CODE) ?? 1;
    const hostAddressBytes = getBytes(msg.attrs, NL80211_ATTR_MAC);
    return { status, hostAddress: hostAddressBytes ? macFromBytes(hostAddressBytes) : undefined };
  }

  async disconnect(ifindex: number): Promise<void> {
    await this.request(NL80211_CMD_DISCONNECT, new NlaBuilder().u32(NL80211_ATTR_IFINDEX, ifindex));
  }

  /** A pairwise key needs `mac` (the peer it is for); a group key needs none. `seq` is an
   * optional replay sequence counter nl80211 can seed the key with. */
  async newKey(
    ifindex: number,
    mac: MacAddress | undefined,
    keyIndex: number,
    cipher: number,
    key: Uint8Array,
    seq?: Uint8Array,
  ): Promise<void> {
    const keyAttrs = new NlaBuilder().u8(NL80211_KEY_IDX, keyIndex).bytes(NL80211_KEY_DATA, key).u32(NL80211_KEY_CIPHER, cipher);
    if (seq) keyAttrs.bytes(NL80211_KEY_SEQ, seq);
    const body = new NlaBuilder().u32(NL80211_ATTR_IFINDEX, ifindex);
    if (mac) body.bytes(NL80211_ATTR_MAC, mac);
    body.nested(NL80211_ATTR_KEY, keyAttrs);
    await this.request(NL80211_CMD_NEW_KEY, body);
  }

  /** Opens the data path: without NL80211_STA_FLAG_AUTHORIZED the kernel drops frames even
   * after the CCMP key is installed. `driver.ts` had no method for this — added as
   * `Station.setAuthorized()`; see the radiod README for why. */
  async setAuthorized(ifindex: number, peer: MacAddress): Promise<void> {
    const flag = 1 << NL80211_STA_FLAG_AUTHORIZED;
    const flags2 = new Uint8Array(8);
    const view = new DataView(flags2.buffer);
    view.setUint32(0, flag, true);
    view.setUint32(4, flag, true);
    await this.request(
      NL80211_CMD_SET_STATION,
      new NlaBuilder().u32(NL80211_ATTR_IFINDEX, ifindex).bytes(NL80211_ATTR_MAC, peer).bytes(NL80211_ATTR_STA_FLAGS2, flags2),
    );
  }

  async sendControlPortFrame(ifindex: number, to: MacAddress, ethertype: number, data: Uint8Array): Promise<void> {
    await this.request(
      NL80211_CMD_CONTROL_PORT_FRAME,
      new NlaBuilder()
        .u32(NL80211_ATTR_IFINDEX, ifindex)
        .bytes(NL80211_ATTR_FRAME, data)
        .bytes(NL80211_ATTR_MAC, to)
        .u16(NL80211_ATTR_CONTROL_PORT_ETHERTYPE, ethertype),
    );
  }

  /** Registers `ifindex` to receive its CONTROL_PORT_FRAME / DISCONNECT / DEL_STATION events
   * on a callback instead of being silently dropped. Call once per open station. */
  openStationStream(ifindex: number, sink: (e: StationEvent) => void): void {
    this.router.registerStream(ifindex, sink);
  }

  closeStationStream(ifindex: number): void {
    this.router.unregister(ifindex);
  }
}

/**
 * Groups a split GET_WIPHY dump's messages by phy index and merges each phy's attributes.
 *
 * The first fragment to carry an attribute wins. Every attribute read here — WIPHY,
 * WIPHY_NAME, SUPPORTED_IFTYPES, CIPHER_SUITES — is emitted in
 * exactly one fragment, so nothing is being chosen between; the duplicated ones (WIPHY,
 * WIPHY_NAME, GENERATION, which repeat in every fragment so a reader can tell whose data it
 * is holding) are identical each time.
 *
 * The one attribute the kernel really does spread across fragments is
 * NL80211_ATTR_WIPHY_BANDS — a band, or even a single band's channel list, per message. This
 * does not merge it, because nothing here reads it. Anything that starts reading bands needs
 * more than this function.
 *
 * A fragment with no NL80211_ATTR_WIPHY is dropped: there is no phy to attribute it to. The
 * kernel puts that attribute on every GET_WIPHY reply, split or not.
 */
export function mergeWiphyDump(replies: readonly GenlMessage[]): Map<number, Map<number, Uint8Array>> {
  const byIndex = new Map<number, Map<number, Uint8Array>>();
  for (const reply of replies) {
    const index = getU32(reply.attrs, NL80211_ATTR_WIPHY);
    if (index === undefined) continue;
    let merged = byIndex.get(index);
    if (!merged) {
      merged = new Map<number, Uint8Array>();
      byIndex.set(index, merged);
    }
    for (const [type, value] of reply.attrs) if (!merged.has(type)) merged.set(type, value);
  }
  return byIndex;
}

function withTimeout<T>(p: Promise<T>, ms: number, onTimeout: () => void): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      onTimeout();
      reject(new Error('no CONNECT event from the kernel'));
    }, ms);
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}
