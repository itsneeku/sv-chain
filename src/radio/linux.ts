/**
 * The Linux driver: nl80211 + rtnetlink + AF_PACKET, through the `SocketProvider` seam
 * (`FfiSocketProvider`, direct `node:ffi` calls to libc). This is the only file that knows
 * the `RadioDriver` / `Station` interface is being filled in by that particular combination;
 * everything above `@sv-chain/radio` stays platform-blind.
 */

import {
  ETH_P_LDN,
  type AssociateOptions,
  type InboundFrame,
  type InformationElement,
  type MacAddress,
  type Phy,
  type RadioCapabilities,
  type RadioDriver,
  type ScanResult,
  type SetKeyOptions,
  type Station,
  type StationEvent as DriverStationEvent,
} from './driver.ts';
import { trace } from '../log.ts';
import { FfiSocketProvider } from './ffi-socket-provider.ts';
import type { SocketProvider } from './socket-provider.ts';
import {
  Nl80211,
  NL80211_IFTYPE_MONITOR,
  NL80211_IFTYPE_STATION,
  IEEE80211_STYPE_ACTION,
  type ControlPortTransport,
  type StationEvent,
} from './nl80211.ts';
import { RouteController } from './rtnetlink.ts';
import { PacketSocket } from './packet.ts';
import { decodeRadiotap, parseManagementFrame } from './radiotap.ts';
import { channelToFreqMhz } from './channels.ts';
import { listPhyNames, driverName, capabilitiesFor, cleanupStaleVif, applyStaticIpFallback, restoreGlobalSysctls, type GlobalSysctlSnapshot } from './quirks.ts';
import { AsyncQueue } from './async-queue.ts';
import { writeFile } from 'node:fs/promises';

const WLAN_EID_RSN = 48;
const WLAN_CIPHER_SUITE_CCMP = 0x000f_ac04;
const WLAN_AKM_SUITE_PSK = 0x000f_ac02;

export class LinuxRadioDriver implements RadioDriver {
  readonly name = 'linux';
  private readonly client: SocketProvider;
  private readonly nl: Nl80211;
  private readonly route: RouteController;

  private constructor(client: SocketProvider, nl: Nl80211, route: RouteController) {
    this.client = client;
    this.nl = nl;
    this.route = route;
  }

  static async open(): Promise<LinuxRadioDriver> {
    const client = new FfiSocketProvider();
    const nl = await Nl80211.connect(client);
    const route = await RouteController.connect(client);
    return new LinuxRadioDriver(client, nl, route);
  }

  async listPhys(): Promise<Phy[]> {
    const phys: Phy[] = [];
    for (const name of await listPhyNames()) {
      const driver = await driverName(name);
      phys.push({ name, driver: driver ?? 'unknown', capabilities: capabilitiesFor(driver) });
    }
    return phys;
  }

  async openStation(options: { phy?: string; signal?: AbortSignal }): Promise<Station> {
    const names = await listPhyNames();
    const phy = options.phy ?? names[0];
    if (!phy) throw new Error('no wifi phy found (checked /sys/class/ieee80211)');
    if (options.phy && !names.includes(options.phy)) {
      throw new Error(`no such wifi phy: ${options.phy} (this machine has ${names.join(', ') || 'none'})`);
    }
    const driver = await driverName(phy);
    const capabilities = capabilitiesFor(driver);
    // Which card a run actually used, named rather than assumed: with a USB adapter plugged in
    // this machine has more than one phy, and the default is simply the first.
    trace({ rec: 'phy-chosen', phy, driver: driver ?? null, chosen: options.phy ? 'asked' : 'default', available: names });
    // One GET_WIPHY dump answers both questions — the index and the control-port path — so
    // reading the capabilities here costs nothing over the `wiphyIndex` call it replaces.
    const wiphyCaps = await this.nl.wiphyCapabilities(phy);
    if (wiphyCaps.controlPort !== 'nl80211') {
      trace({ rec: 'control-port', phy, transport: wiphyCaps.controlPort, reason: 'phy does not advertise NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211' });
    }
    return new LinuxStation(this.client, this.nl, this.route, wiphyCaps.index, capabilities, wiphyCaps.controlPort);
  }

  async close(): Promise<void> {
    await this.route.close();
    await this.client.close();
  }
}

/** Exported only so `test/radio/control-port.test.ts` can build one over a fake kernel; a real
 * one always comes from `LinuxRadioDriver.openStation`, which reads `controlPort` off the phy. */
export class LinuxStation implements Station {
  readonly capabilities: RadioCapabilities;
  private readonly vifName = 'ldnclient';
  private readonly client: SocketProvider;
  private readonly nl: Nl80211;
  private readonly route: RouteController;
  private readonly wiphy: number;
  /**
   * Which way EtherType 0x88B7 travels on this card. Decided once, from the phy's ext-feature
   * bits, and used in three places: the CONNECT attributes, `send()`, and `onDataFrame`.
   */
  private readonly controlPort: ControlPortTransport;

  private ifindex: number | undefined = undefined;
  private stationAddress: MacAddress | undefined = undefined;
  hostAddress: MacAddress | undefined = undefined;
  private packet: PacketSocket | undefined = undefined;
  private readonly queue = new AsyncQueue<InboundFrame>();
  private readonly eventQueue = new AsyncQueue<DriverStationEvent>();
  private readonly teardownFns: (() => void)[] = [];
  /** Machine-wide sysctls `static-ip-fallback` changed, and their values before it did. */
  private globalSysctls: GlobalSysctlSnapshot = [];

  constructor(
    client: SocketProvider,
    nl: Nl80211,
    route: RouteController,
    wiphy: number,
    capabilities: RadioCapabilities,
    controlPort: ControlPortTransport,
  ) {
    this.client = client;
    this.nl = nl;
    this.route = route;
    this.wiphy = wiphy;
    this.capabilities = capabilities;
    this.controlPort = controlPort;
  }

  get address(): MacAddress {
    if (!this.stationAddress) throw new Error('station has no address yet: call associate() first');
    return this.stationAddress;
  }

  private hasQuirk(name: string): boolean {
    return this.capabilities.quirks.includes(name);
  }

  async scan(options: { channels: readonly number[]; dwellMs: number; signal?: AbortSignal }): Promise<ScanResult[]> {
    if (this.hasQuirk('stale-vif-cleanup')) await cleanupStaleVif(this.nl, 'ldn-mon');
    if (this.hasQuirk('stale-vif-cleanup')) await cleanupStaleVif(this.nl, this.vifName);
    const { ifindex } = await this.nl.newInterface(this.wiphy, 'ldn-mon', NL80211_IFTYPE_MONITOR, true);
    try {
      await this.route.up(ifindex);
      if (this.hasQuirk('power-save-off')) await this.nl.setPowerSave(ifindex, false).catch(() => {});

      const packet = await PacketSocket.bind(this.client, ifindex);
      try {
        const results: ScanResult[] = [];
        for (const channel of options.channels) {
          if (options.signal?.aborted) break;
          const freq = channelToFreqMhz(channel);
          if (freq === undefined) continue;
          await this.nl.setChannel(ifindex, freq);
          const before = results.length;
          const counts = await dwellOnChannel(packet, channel, options.dwellMs, results, options.signal);
          trace({
            rec: 'scan-dwell',
            channel,
            dwellMs: options.dwellMs,
            framesSeen: counts.framesSeen,
            advertisementFrames: counts.advertisementFrames,
          });
        }
        return results;
      } finally {
        await packet.close();
      }
    } finally {
      await this.nl.delInterface(ifindex).catch(() => {});
    }
  }

  async associate(options: AssociateOptions): Promise<void> {
    if (this.ifindex !== undefined) throw new Error('station is already associated');

    if (this.hasQuirk('stale-vif-cleanup')) await cleanupStaleVif(this.nl, this.vifName);
    const { ifindex, address } = await this.nl.newInterface(this.wiphy, this.vifName, NL80211_IFTYPE_STATION, false);

    try {
      await this.route.up(ifindex);
      await disableIpv6(this.vifName);
      // Order matters, and this is the order the live-proven reference uses:
      // NEW_INTERFACE -> CONNECT -> NEW_KEY -> REGISTER_FRAME. It never sets power
      // save on a station vif (the card answers EOPNOTSUPP anyway), and it registers
      // the action-frame handler only once associated.
      const freq = channelToFreqMhz(options.channel);
      if (freq === undefined) throw new Error(`bad channel: ${options.channel}`);
      const ie = buildAssociationIe(options.elements);

      const outcome = await this.nl.connect(ifindex, options.ssid, freq, options.bssid, ie, 10_000, this.controlPort);
      trace({ rec: 'associate', ifindex, status: outcome.status, controlPort: this.controlPort,
              host: outcome.hostAddress ? Buffer.from(outcome.hostAddress).toString('hex') : null });
      if (outcome.status !== 0) throw new Error(`association rejected, status ${outcome.status}`);
      if (!outcome.hostAddress) throw new Error('CONNECT event had no peer address');

      await this.nl.registerFrame(ifindex, IEEE80211_STYPE_ACTION);

      // Power save off, once associated — the order the reference uses, and for the
      // reason its own comment gives: a dozing station only wakes on the console's
      // 100 TU beacons, which pins the link at roughly 11-15 exchanges/s. It is a
      // throughput fix, not an association one, so it belongs here and not before
      // CONNECT. nl80211 answers EOPNOTSUPP on this card, so fall back to `iw`,
      // which is what the live-proven path uses, and report what actually took.
      if (this.hasQuirk('power-save-off')) await this.disablePowerSave(ifindex);

      // Bound ETH_P_ALL, so on a `netdev` card this one socket carries the control port too:
      // without NL80211_ATTR_CONTROL_PORT_OVER_NL80211 the kernel hands 0x88B7 frames to the
      // netdev like any other, and `onDataFrame` already tags them by their EtherType. The
      // receive side needs no second socket — only the send side has to be redirected.
      const packet = await PacketSocket.bind(this.client, ifindex);
      this.teardownFns.push(packet.onFrame((data) => this.onDataFrame(data)));
      this.teardownFns.push(packet.onClosed(() => this.queue.close()));
      this.nl.openStationStream(ifindex, (event) => this.onStationEvent(event));

      this.ifindex = ifindex;
      this.stationAddress = address;
      this.hostAddress = outcome.hostAddress;
      this.packet = packet;
    } catch (e) {
      await this.nl.delInterface(ifindex).catch(() => {});
      throw e;
    }
  }

  private async disablePowerSave(ifindex: number): Promise<void> {
    try {
      await this.nl.setPowerSave(ifindex, false);
      trace({ rec: 'power-save', ifname: this.vifName, via: 'nl80211', enabled: false });
      return;
    } catch (error) {
      trace({ rec: 'power-save', ifname: this.vifName, via: 'nl80211', failed: String(error) });
    }
    try {
      const { execFile } = await import('node:child_process');
      const { promisify } = await import('node:util');
      await promisify(execFile)('iw', ['dev', this.vifName, 'set', 'power_save', 'off']);
      const { stdout } = await promisify(execFile)('iw', ['dev', this.vifName, 'get', 'power_save']);
      const off = /off/i.test(stdout);
      trace({ rec: 'power-save', ifname: this.vifName, via: 'iw', enabled: !off });
      if (!off) trace({ rec: 'power-save-warning', ifname: this.vifName, detail: stdout.trim() });
    } catch (error) {
      // Not fatal: the link works, just slowly. Say so rather than failing the join.
      trace({ rec: 'power-save', ifname: this.vifName, via: 'iw', failed: String(error) });
    }
  }

  async disassociate(): Promise<void> {
    if (this.ifindex === undefined) return;
    await this.nl.disconnect(this.ifindex).catch(() => {});
    await this.teardownVif();
  }

  async setKey(options: SetKeyOptions): Promise<void> {
    if (this.ifindex === undefined) throw new Error('station is not associated');
    const mac = options.type === 'pairwise' ? (options.peer ?? this.hostAddress) : undefined;
    if (options.type === 'pairwise' && !mac) throw new Error('a pairwise key needs a peer address');
    await this.nl.newKey(this.ifindex, mac, options.index, options.cipher, options.data, options.seq);
  }

  async addNeighbor(ip: string, mac: MacAddress): Promise<void> {
    if (this.ifindex === undefined) throw new Error('station is not associated');
    await this.route.addNeighbor(this.ifindex, ip, mac);
  }

  async setAuthorized(): Promise<void> {
    if (this.ifindex === undefined || !this.hostAddress) throw new Error('station is not associated');
    await this.nl.setAuthorized(this.ifindex, this.hostAddress);
  }

  async configureAddress(options: { address: string; broadcast: string; prefixLength: number }): Promise<void> {
    if (this.ifindex === undefined) throw new Error('station is not associated');
    await this.route.addAddress(this.ifindex, options.address, options.broadcast, options.prefixLength);
    if (this.hasQuirk('static-ip-fallback')) {
      // Everything else it writes is scoped to the vif and dies with it; these two are not, so
      // hold on to what they were and put them back in `teardownVif`.
      this.globalSysctls = await applyStaticIpFallback(this.vifName, options.address, options.broadcast);
    }
  }

  async send(frame: InboundFrame): Promise<void> {
    if (this.ifindex === undefined) throw new Error('station is not associated');
    if (frame.etherType === ETH_P_LDN && this.controlPort === 'nl80211') {
      await this.nl.sendControlPortFrame(this.ifindex, frame.target, ETH_P_LDN, frame.payload);
      return;
    }
    // Otherwise it goes out the netdev as an ordinary Ethernet frame. mac80211 lets an
    // unauthorized station transmit exactly one thing — a frame whose EtherType is the
    // control-port EtherType CONNECT named, sent from the vif's own address — which is what
    // `@sv-chain/ldn` already supplies as `frame.source`.
    if (!this.packet) throw new Error('station has no data socket yet');
    const out = new Uint8Array(14 + frame.payload.length);
    out.set(frame.target, 0);
    out.set(frame.source, 6);
    new DataView(out.buffer).setUint16(12, frame.etherType, false);
    out.set(frame.payload, 14);
    await this.packet.send(out);
  }

  frames(signal?: AbortSignal): AsyncIterable<InboundFrame> {
    return untilAborted(this.queue, signal);
  }

  events(signal?: AbortSignal): AsyncIterable<DriverStationEvent> {
    return untilAborted(this.eventQueue, signal);
  }

  async close(): Promise<void> {
    await this.teardownVif();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private onDataFrame(data: Uint8Array): void {
    if (data.length < 14) return;
    const target = data.slice(0, 6) as MacAddress;
    const source = data.slice(6, 12) as MacAddress;
    const etherType = new DataView(data.buffer, data.byteOffset).getUint16(12, false);
    // An ETH_P_ALL socket is handed outgoing frames as well as incoming ones, so on a `netdev`
    // card every control-port frame we send comes straight back here. On the nl80211 path it
    // cannot: those never touch this socket. Dropping our own echo keeps the two paths'
    // frame streams identical, and is a no-op on the proven one.
    const ours = this.stationAddress;
    if (etherType === ETH_P_LDN && ours && source.every((b, i) => b === ours[i])) return;
    this.queue.push({ source, target, etherType, payload: data.slice(14) });
  }

  private onStationEvent(event: StationEvent): void {
    trace({ rec: 'station-event', kind: event.kind });
    if (event.kind === 'controlPort') {
      this.queue.push({
        source: event.from,
        target: this.stationAddress ?? event.from,
        etherType: ETH_P_LDN,
        payload: event.data,
      });
    } else if (event.kind === 'frame') {
      this.eventQueue.push({ kind: 'action', from: event.from, frequency: event.frequency, body: event.body });
    } else {
      // A disassociation ends both streams: without this, a mid-run disassociation just
      // makes `frames()` go quiet, indistinguishable from an ordinary idle link.
      this.eventQueue.push({ kind: 'disassociated', reason: event.reason });
      this.queue.close();
      this.eventQueue.close();
    }
  }

  private async teardownVif(): Promise<void> {
    // Before the vif goes: these are the only changes a run makes that the vif's own deletion
    // would not undo, so the machine is left as it was found.
    if (this.globalSysctls.length) {
      const restored = this.globalSysctls;
      this.globalSysctls = [];
      await restoreGlobalSysctls(restored);
      trace({ rec: 'sysctl-restored', keys: restored.map(([key]) => key) });
    }
    for (const fn of this.teardownFns.splice(0)) fn();
    this.queue.close();
    this.eventQueue.close();
    if (this.ifindex !== undefined) {
      this.nl.closeStationStream(this.ifindex);
      await this.packet?.close().catch(() => {});
      await this.nl.delInterface(this.ifindex).catch(() => {});
    }
    this.ifindex = undefined;
    this.stationAddress = undefined;
    this.hostAddress = undefined;
    this.packet = undefined;
  }
}

interface DwellCounts {
  framesSeen: number;
  /** Vendor Action frames accepted; every one is a candidate advertisement. */
  advertisementFrames: number;
}

function dwellOnChannel(
  packet: PacketSocket,
  channel: number,
  dwellMs: number,
  results: ScanResult[],
  signal?: AbortSignal,
): Promise<DwellCounts> {
  return new Promise((resolve) => {
    const counts: DwellCounts = { framesSeen: 0, advertisementFrames: 0 };
    const unsubscribe = packet.onFrame((data) => {
      counts.framesSeen++;
      const radiotap = decodeRadiotap(data);
      if (!radiotap) return;
      const mgmt = parseManagementFrame(radiotap.frame);
      if (!mgmt) return;
      // Action frames only. An LDN advertisement is ~1364 bytes — a 12-byte action header, 40
      // bytes of network id/version/format/nonce, then 32 + 0x500 of ciphertext — and an
      // information element's length field is one byte, so it cannot ride a beacon or a probe
      // response. Both subtypes used to be accepted here and were always discarded downstream: a
      // beacon's vendor element starts with its 3-byte OUI, and the advertisement decode rejects
      // anything whose first byte is not 0x7f.
      if (mgmt.subtype !== IEEE80211_STYPE_ACTION) return;
      counts.advertisementFrames++;

      results.push({
        bssid: mgmt.source,
        ssid: mgmt.elements.find((e) => e.id === 0)?.bytes ?? new Uint8Array(0),
        channel,
        elements: mgmt.elements,
      });
    });

    const finish = () => {
      clearTimeout(timer);
      unsubscribe();
      resolve(counts);
    };
    const timer = setTimeout(finish, dwellMs);
    signal?.addEventListener('abort', finish, { once: true });
  });
}

/** The fixed RSN element every LDN association uses (group=CCMP, pairwise=[CCMP], akm=[PSK]),
 * built here rather than trusted to the caller: it is cipher-suite negotiation metadata, not
 * protocol or key knowledge, so it belongs with "no driver needs prod.keys", not with
 * `@sv-chain/ldn`. Any extra elements the caller supplied (`AssociateOptions.elements`) ride
 * alongside it, sorted by tag like ns2jb's own `encode_elements`. */
export function buildAssociationIe(extra?: readonly InformationElement[]): Uint8Array {
  const rsn = new Uint8Array(20);
  const view = new DataView(rsn.buffer);
  view.setUint16(0, 1, true); // version
  view.setUint32(2, WLAN_CIPHER_SUITE_CCMP, false); // group cipher (big-endian OUI+suite)
  view.setUint16(6, 1, true); // pairwise count
  view.setUint32(8, WLAN_CIPHER_SUITE_CCMP, false);
  view.setUint16(12, 1, true); // akm count
  view.setUint32(14, WLAN_AKM_SUITE_PSK, false);
  view.setUint16(18, 12, true); // RSN capabilities

  // A plain array, sorted by id with a stable sort (Array#sort has been spec-stable since
  // ES2019): unlike the Map this used to use, two elements sharing an id — a real shape, not
  // a hypothetical one; see `ScanResult.elements`'s own comment — both survive, in order.
  const elements: InformationElement[] = [{ id: WLAN_EID_RSN, bytes: rsn }, ...(extra ?? [])];
  elements.sort((a, b) => a.id - b.id);

  const total = elements.reduce((n, e) => n + 2 + e.bytes.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const e of elements) {
    out[offset] = e.id;
    out[offset + 1] = e.bytes.length;
    out.set(e.bytes, offset + 2);
    offset += 2 + e.bytes.length;
  }
  return out;
}

async function disableIpv6(ifname: string): Promise<void> {
  await writeFile(`/proc/sys/net/ipv6/conf/${ifname}/disable_ipv6`, '1').catch(() => {});
}


/**
 * Stops one consumer's iteration when its signal aborts, WITHOUT closing the queue.
 *
 * Closing it was the bug: these streams are handed from one reader to the next (the LDN
 * layer reads frames to join, then hands the station to the Pia session), and aborting
 * the first reader's signal tore down the stream for everybody after it. The second
 * reader then saw not one single frame, with nothing to say why.
 */
async function* untilAborted<T>(queue: AsyncQueue<T>, signal?: AbortSignal): AsyncIterable<T> {
  if (!signal) {
    yield* queue;
    return;
  }
  const iterator = queue[Symbol.asyncIterator]();
  const aborted = new Promise<'aborted'>((resolve) => {
    if (signal.aborted) resolve('aborted');
    else signal.addEventListener('abort', () => resolve('aborted'), { once: true });
  });
  for (;;) {
    if (signal.aborted) return;
    const next = await Promise.race([iterator.next(), aborted]);
    if (next === 'aborted' || next.done) return;
    yield next.value;
  }
}
