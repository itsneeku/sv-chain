/**
 * The ESP32 driver: the same `RadioDriver` / `Station` seam `LinuxRadioDriver` fills, served by an
 * external board over USB serial instead of the host kernel's nl80211 stack. Modelled on
 * pokeldn's `pokeldn/ldn/esp32_wlan.py`, which maps the same board onto its own `ldn.wlan` seam.
 *
 * **NOTHING HERE HAS EVER RUN ON HARDWARE.** There is no board. Everything below is read off
 * pokeldn's host code and the firmware source, and tested against that Python and against a fake
 * serial port. Treat every behavioural claim in these comments as "this is what the reference
 * does", never as "this is what we measured".
 *
 * Three things about the board shape this file, and each one is a real divergence from the Linux
 * driver rather than a stylistic choice:
 *
 *  1. **The CCMP key travels inside the join.** `STA_JOIN` carries channel, BSSID, SSID *and* the
 *     16-byte key in one command (`radio.c` `sta_join`), and the board installs the key itself
 *     once associated. Our seam has `associate()` first and `setKey()` after. So `associate()`
 *     records what it was given and returns, and the first pairwise `setKey()` is what actually
 *     sends `STA_JOIN` and waits for the link. The alternative — changing the seam so the key
 *     comes with the association — would have meant touching `LinuxRadioDriver` and
 *     `@sv-chain/ldn`, putting a live-proven path at risk for a board that does not exist yet. The visible consequence: an association that the board refuses is
 *     reported from `setKey()`, not from `associate()`.
 *  2. **The board needs a BSSID.** `esp_wifi_connect` is called with `bssid_set = true`, and the
 *     firmware rejects a multicast first byte outright. `joinUnionCircle` deliberately passes no
 *     BSSID (see `AssociateOptions.bssid`). So this station remembers, per channel, the source
 *     address of every advertisement it saw during its own `scan()`, and uses that when the
 *     caller names none — which is exactly what the reference does, since it passes
 *     `bssid=network.address`, the advertisement's sender. If a channel had more than one such
 *     sender, this throws and names them rather than picking one.
 *  3. **There is no host network interface.** The board is the whole radio; the PC has no vif, no
 *     address, no neighbour table. `configureAddress`, `addNeighbor` and `setAuthorized` are
 *     therefore no-ops, each marked below.
 */

import { trace } from '../log.ts';
import {
  ETH_P_IPV4,
  type AssociateOptions,
  type InboundFrame,
  type MacAddress,
  type Phy,
  type RadioCapabilities,
  type RadioDriver,
  type ScanResult,
  type SetKeyOptions,
  type Station,
  type StationEvent,
} from './driver.ts';
import { Esp32UdpTransport, type Esp32LoopEndpoint } from './esp32-udp.ts';
import { AsyncQueue } from './async-queue.ts';
import { channelToFreqMhz } from './channels.ts';
import { formatMac, macFromBytes } from './mac.ts';
import { parseManagementFrame, IEEE80211_STYPE_ACTION } from './radiotap.ts';
import { esp32Capabilities } from './quirks.ts';
import { Esp32Link, RadioError, type SerialPort } from './esp32-link.ts';
import {
  CMD_CHANNEL,
  CMD_ETH_TX,
  CMD_SNIFF,
  CMD_STA_JOIN,
  CMD_STATUS,
  CMD_STOP,
  LINK_KEY_FAILED,
  LINK_TIMEOUT,
  MSG_LINK,
  MSG_RESULT,
  MSG_RX_ETH,
  MSG_RX_MGMT,
  MSG_RX_SNIFF,
  MSG_STATUS,
  WIRE_MAX_PAYLOAD,
  boardTarget,
  buildEthernetFrame,
  channelPayload,
  parseLink,
  parseRxManagement,
  sniffPayload,
  staJoinPayload,
  type Frame,
} from './esp32-protocol.ts';

/**
 * The board is 2.4 GHz only. The firmware rejects anything outside 1..13 outright (`radio.c`
 * `sta_join`/`set_channel`: `if (channel < 1 || channel > 13 ...) return ESP_ERR_INVALID_ARG`), so
 * 14 — legal in a few regions but refused here — would fail the whole scan rather than be skipped.
 */
const HIGHEST_CHANNEL = 13;

export interface Esp32DriverOptions {
  /** An already-open byte stream, e.g. a test's fake. Takes precedence over `path`. */
  serial?: SerialPort;
  /** The tty to open, e.g. `/dev/ttyACM0`. */
  path?: string;
  baud?: number;
  /**
   * The board's transmit power in 0.25 dBm units; 0 (the default) leaves the driver's maximum, which
   * is also what pokeldn's `sta_join_payload` sends — its `power` argument defaults to 0 and nothing
   * in pokeldn overrides it per chip. An earlier version of this file forced 34 on an ESP32-C3,
   * citing `esp32_wlan.LOW_TX_POWER`; no such symbol exists in pokeldn, the claim was unverifiable
   * with no board, and capping a C3 would only shorten its range. Pass a value here if a real board
   * ever turns out to need one.
   */
  txPower?: number;
  /** How long one HELLO waits, in ms. The default suits a board; a test's fake answers at once. */
  helloTimeoutMs?: number;
}

export class Esp32RadioDriver implements RadioDriver {
  readonly name = 'esp32';
  private readonly link: Esp32Link;
  private readonly txPower: number;

  private constructor(link: Esp32Link, txPower: number) {
    this.link = link;
    this.txPower = txPower;
  }

  static async open(options: Esp32DriverOptions = {}): Promise<Esp32RadioDriver> {
    const port = options.serial ?? (await openPath(options.path, options.baud));
    const link = await Esp32Link.open(port, options.helloTimeoutMs === undefined ? {} : { helloTimeoutMs: options.helloTimeoutMs });
    const target = boardTarget(link.info);
    const txPower = options.txPower ?? 0;
    trace({ rec: 'esp32-open', target, txPower, staMac: formatMac(macFromBytes(link.info.staMac)) });
    return new Esp32RadioDriver(link, txPower);
  }

  /** One board, one radio. `driver` is the chip the board's HELLO named. */
  async listPhys(): Promise<Phy[]> {
    return [{ name: 'esp32', driver: boardTarget(this.link.info) || 'esp32', capabilities: esp32Capabilities() }];
  }

  async openStation(_options: { phy?: string; signal?: AbortSignal } = {}): Promise<Station> {
    return new Esp32Station(this.link, this.txPower);
  }

  async close(): Promise<void> {
    await this.link.close();
  }
}

async function openPath(path: string | undefined, baud: number | undefined): Promise<SerialPort> {
  if (!path) throw new RadioError('the esp32 driver needs --port /dev/ttyACM0 (or a SerialPort to use)');
  const { openTtySerialPort } = await import('./esp32-serial.ts');
  return openTtySerialPort(path, baud);
}

/** What `associate()` recorded, waiting for the key that completes it. */
interface PendingJoin {
  ssid: Uint8Array;
  channel: number;
  bssid: MacAddress;
}

export class Esp32Station implements Station {
  readonly capabilities = esp32Capabilities();
  private readonly link: Esp32Link;
  private readonly txPower: number;

  private stationAddress: MacAddress | undefined;
  hostAddress: MacAddress | undefined;
  private pendingJoin: PendingJoin | undefined;
  private joined = false;
  private readonly queue = new AsyncQueue<InboundFrame>();
  private readonly eventQueue = new AsyncQueue<StationEvent>();
  /** Advertisement senders heard while scanning, per channel; see this file's header, point 2. */
  private readonly seenOnChannel = new Map<number, Map<string, MacAddress>>();
  private unsubscribe: (() => void) | undefined;
  private unsubscribeClose: (() => void) | undefined;

  constructor(link: Esp32Link, txPower: number) {
    this.link = link;
    this.txPower = txPower;
  }

  get address(): MacAddress {
    if (!this.stationAddress) throw new Error('station has no address yet: call associate() and setKey() first');
    return this.stationAddress;
  }

  /**
   * Hops the channels and collects what the board reports as RX_MGMT: in idle mode it forwards
   * every LDN action frame whole (`radio.c` `promiscuous_rx`, the `LDN_ACTION` branch), which is
   * what pokeldn's own scan reads too.
   *
   * SNIFF is NOT used here, and that is deliberate: `CMD_SNIFF` puts the board in its census mode,
   * where frames come back as RX_SNIFF and the idle RX_MGMT path stops. `sniff()` below exposes it
   * for diagnostics; the scan stays on the path the reference uses.
   */
  async scan(options: { channels: readonly number[]; dwellMs: number; signal?: AbortSignal }): Promise<ScanResult[]> {
    // A refused join leaves the board connecting, and CHANNEL is refused unless it is idle
    // (pokeldn's ESP32 notes, Joining).
    await this.link.request(CMD_STOP, new Uint8Array(0), MSG_RESULT, 5000).catch(() => {});
    // Only this scan's hearings decide the BSSID; a lobby that has since moved must not still
    // count as a candidate.
    this.seenOnChannel.clear();

    const results: ScanResult[] = [];
    const collect = this.link.subscribe((frame) => {
      if (frame.type !== MSG_RX_MGMT) return;
      const message = parseRxManagement(frame.payload);
      const mgmt = parseManagementFrame(message.frame);
      if (!mgmt || mgmt.subtype !== IEEE80211_STYPE_ACTION) return;
      results.push({ bssid: mgmt.source, ssid: new Uint8Array(0), channel: message.channel, elements: mgmt.elements, signal: message.rssi });
      this.remember(message.channel, mgmt.source);
    });
    try {
      for (const channel of options.channels) {
        if (options.signal?.aborted) break;
        if (channel > HIGHEST_CHANNEL) {
          // 5 GHz: the board refuses it, and a refusal would fail the whole scan.
          trace({ rec: 'esp32-scan-skip', channel, why: 'the board is 2.4 GHz only' });
          continue;
        }
        const before = results.length;
        await this.link.request(CMD_CHANNEL, channelPayload(channel), MSG_RESULT);
        await sleep(options.dwellMs, options.signal);
        trace({ rec: 'scan-dwell', channel, dwellMs: options.dwellMs, advertisements: results.length - before });
      }
    } finally {
      collect();
    }
    return results;
  }

  private remember(channel: number, source: MacAddress): void {
    let perChannel = this.seenOnChannel.get(channel);
    if (!perChannel) {
      perChannel = new Map();
      this.seenOnChannel.set(channel, perChannel);
    }
    perChannel.set(formatMac(source), source);
  }

  /**
   * Records the association. Nothing goes to the board yet: `STA_JOIN` needs the CCMP key, which
   * arrives at `setKey()`. See this file's header, point 1.
   */
  async associate(options: AssociateOptions): Promise<void> {
    if (this.joined || this.pendingJoin) throw new Error('station is already associated');
    if (options.ssid.length !== 32) {
      throw new Error(`the board joins by 32-character hex SSID; got ${options.ssid.length} bytes`);
    }
    if (channelToFreqMhz(options.channel) === undefined) throw new Error(`bad channel: ${options.channel}`);
    const bssid = options.bssid ?? this.bssidFromScan(options.channel);
    if (bssid[0]! & 1) throw new Error(`the board refuses a multicast BSSID (${formatMac(bssid)})`);
    this.pendingJoin = { ssid: options.ssid, channel: options.channel, bssid };
    // `AssociateOptions.elements` has no home here: the board builds its own association request
    // (pokeldn's ESP32 notes lists the elements it sends) and takes no extra ones. Say so rather
    // than dropping them silently.
    if (options.elements?.length) {
      trace({ rec: 'esp32-ignored-elements', count: options.elements.length, why: 'the board builds its own association request' });
    }
    trace({ rec: 'esp32-associate-deferred', channel: options.channel, bssid: formatMac(bssid) });
  }

  private bssidFromScan(channel: number): MacAddress {
    const candidates = [...(this.seenOnChannel.get(channel)?.values() ?? [])];
    if (candidates.length === 1) return candidates[0]!;
    if (candidates.length === 0) {
      throw new Error(`the board needs a BSSID to join, and this station's scan heard no advertisement on channel ${channel}; pass AssociateOptions.bssid`);
    }
    throw new Error(
      `the board needs one BSSID to join, but channel ${channel} had ${candidates.length}: ${candidates.map(formatMac).join(', ')}; pass AssociateOptions.bssid`,
    );
  }

  /**
   * The first pairwise key sends `STA_JOIN` and waits for the board's LINK. The group key that
   * follows is a no-op: the firmware installs both a pairwise and a group key from the one key in
   * `STA_JOIN` (`radio.c` `sta_install_keys`), so there is nothing left to send — and refusing it
   * would break `@sv-chain/ldn`, which installs both.
   */
  async setKey(options: SetKeyOptions): Promise<void> {
    if (this.joined) {
      trace({ rec: 'esp32-key-ignored', type: options.type, why: 'the board installed both keys at STA_JOIN' });
      return;
    }
    const pending = this.pendingJoin;
    if (!pending) throw new Error('station is not associated');
    if (options.type !== 'pairwise') throw new Error('the board takes the pairwise key first; it derives the group key from it');
    if (options.data.length !== 16) throw new Error(`the board takes a 16-byte CCMP key, got ${options.data.length}`);

    const mac = randomLocalMac();
    const payload = staJoinPayload({
      channel: pending.channel,
      bssid: pending.bssid,
      ssid: pending.ssid,
      key: options.data,
      mac,
      power: this.txPower,
    });
    this.startStream();
    const link = this.nextLink();
    await this.link.request(CMD_STA_JOIN, payload, MSG_RESULT, 5000);
    const result = await link;
    if (!result.up) {
      // A refused join leaves the board connecting; STOP puts it back to idle so the next scan's
      // CHANNEL is accepted (pokeldn's ESP32 notes, Joining).
      await this.link.request(CMD_STOP, new Uint8Array(0), MSG_RESULT, 5000).catch(() => {});
      this.stopStream();
      this.pendingJoin = undefined;
      throw new RadioError(`the board could not join: ${linkReason(result.reason)}`);
    }
    // The board reports the address it joined under — it picks its own when STA_JOIN carried
    // zeros, so trust its answer over what we asked for.
    this.stationAddress = macFromBytes(result.mac);
    this.hostAddress = pending.bssid;
    this.joined = true;
    this.pendingJoin = undefined;
    trace({ rec: 'esp32-joined', mac: formatMac(this.stationAddress), host: formatMac(pending.bssid) });
  }

  /** Resolves on the board's next LINK message. */
  private nextLink(): Promise<{ up: boolean; reason: number; mac: Uint8Array }> {
    return new Promise((resolve, reject) => {
      const stop = this.link.subscribe((frame) => {
        if (frame.type !== MSG_LINK) return;
        stop();
        clearTimeout(timer);
        resolve(parseLink(frame.payload));
      });
      const timer = setTimeout(() => {
        stop();
        reject(new RadioError('the board sent no LINK after STA_JOIN'));
      }, 10_000);
    });
  }

  async disassociate(): Promise<void> {
    if (!this.joined && !this.pendingJoin) return;
    await this.link.request(CMD_STOP, new Uint8Array(0), MSG_RESULT, 5000).catch(() => {});
    this.stopStream();
    this.joined = false;
    this.pendingJoin = undefined;
    this.stationAddress = undefined;
    this.hostAddress = undefined;
  }

  /**
   * No-op: the board joins the controlled port itself once its key is in (`radio.c`
   * `sta_install_keys`, then the data path opens). There is no host-side station flag to set, and
   * the reference's own `set_authorized` is empty too.
   */
  async setAuthorized(): Promise<void> {}

  /**
   * No-op: there is no host interface to address. IP and UDP are built in userspace above this
   * seam (`driver.ts`'s header), and the board has no kernel path at all.
   */
  async configureAddress(_options: { address: string; broadcast: string; prefixLength: number }): Promise<void> {}

  /**
   * No-op: with no host interface there is no neighbour table to pin, and nothing here ever waits
   * on ARP — every frame is addressed by MAC by the layer above.
   */
  async addNeighbor(_ip: string, _mac: MacAddress): Promise<void> {}

  async send(frame: InboundFrame): Promise<void> {
    if (!this.joined) throw new Error('station is not associated');
    const out = buildEthernetFrame(frame.target, frame.source, frame.etherType, frame.payload);
    if (out.length > WIRE_MAX_PAYLOAD) throw new Error(`frame is ${out.length} bytes, the board takes ${WIRE_MAX_PAYLOAD}`);
    // ETH_TX has no reply: the board reports failures in its STATUS counters, not per frame.
    await this.link.send(CMD_ETH_TX, out);
  }

  /**
   * A `UdpTransport` for the resident worker's plain-UDP leg, carried over the board. The Linux path
   * binds a kernel socket to our link-local address for this; the board has no interface to bind, so
   * the datagrams ride ETH_TX/RX_ETH instead (see `esp32-udp.ts`). The station must be joined —
   * `send` enforces that, and `hostAddress` is set the moment it is.
   *
   * It taps the serial link directly for RX_ETH rather than `frames()`, because the Pia session owns
   * `frames()`; the link's subscription is a broadcast, so both see every frame and filter disjoint
   * ports.
   */
  openLoopTransport(params: { localAddress: string; localPort: number; remoteAddress: string; remotePort: number }): Esp32UdpTransport {
    if (!this.joined || !this.stationAddress || !this.hostAddress) {
      throw new Error('the station must be joined before its loop transport opens');
    }
    const ourMac = this.stationAddress;
    const hostMac = this.hostAddress;
    const endpoint: Esp32LoopEndpoint = {
      sendIpPacket: (ipPacket) => this.send({ source: ourMac, target: hostMac, etherType: ETH_P_IPV4, payload: ipPacket }),
      onEthernet: (listener) =>
        this.link.subscribe((frame) => {
          if (frame.type === MSG_RX_ETH) listener(frame.payload);
        }),
    };
    return new Esp32UdpTransport({ endpoint, ...params });
  }

  frames(signal?: AbortSignal): AsyncIterable<InboundFrame> {
    return untilAborted(this.queue, signal);
  }

  events(signal?: AbortSignal): AsyncIterable<StationEvent> {
    return untilAborted(this.eventQueue, signal);
  }

  /** The board's own counters, as its STATUS text. For `sv-chain doctor` and the trace. */
  async status(): Promise<string> {
    const payload = await this.link.request(CMD_STATUS, new Uint8Array(0), MSG_STATUS);
    return new TextDecoder().decode(payload);
  }

  /**
   * Puts the board in census mode: every management and data frame to or from `mac` on `channel`
   * comes back as RX_SNIFF. Diagnostics only — it is not part of a join, and it stops the idle
   * RX_MGMT path `scan()` depends on, so send STOP (or `scan()`, which does) afterwards.
   */
  async sniff(channel: number, mac: MacAddress): Promise<void> {
    await this.link.request(CMD_SNIFF, sniffPayload(channel, mac), MSG_RESULT, 5000);
  }

  async close(): Promise<void> {
    await this.disassociate().catch(() => {});
    this.stopStream();
    this.queue.close();
    this.eventQueue.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private startStream(): void {
    if (this.unsubscribe) return;
    this.unsubscribe = this.link.subscribe((frame) => this.onMessage(frame));
    this.unsubscribeClose = this.link.onClose(() => {
      // The board leaving USB is a disassociation as far as everything above here is concerned:
      // without this the streams just go quiet, which reads as an idle link (`driver.ts`,
      // `StationEvent`).
      this.eventQueue.push({ kind: 'disassociated', reason: undefined });
      this.queue.close();
      this.eventQueue.close();
    });
  }

  private stopStream(): void {
    this.unsubscribe?.();
    this.unsubscribeClose?.();
    this.unsubscribe = undefined;
    this.unsubscribeClose = undefined;
  }

  private onMessage(frame: Frame): void {
    if (frame.type === MSG_RX_ETH) {
      if (frame.payload.length < 14) return;
      const view = new DataView(frame.payload.buffer, frame.payload.byteOffset);
      this.queue.push({
        target: macFromBytes(frame.payload, 0),
        source: macFromBytes(frame.payload, 6),
        etherType: view.getUint16(12, false),
        payload: frame.payload.slice(14),
      });
      return;
    }
    if (frame.type === MSG_RX_MGMT) {
      // Advertisements keep arriving once joined; `@sv-chain/ldn` reads them as action events.
      const message = parseRxManagement(frame.payload);
      const mgmt = parseManagementFrame(message.frame);
      if (!mgmt || mgmt.subtype !== IEEE80211_STYPE_ACTION) return;
      this.eventQueue.push({
        kind: 'action',
        from: mgmt.source,
        frequency: channelToFreqMhz(message.channel),
        body: message.frame.slice(24),
      });
      return;
    }
    if (frame.type === MSG_RX_SNIFF) return; // census mode; nothing above this seam reads it
    if (frame.type === MSG_LINK) {
      // The LINK that answers our own STA_JOIN belongs to `setKey`'s wait, not here.
      if (!this.joined) return;
      const link = parseLink(frame.payload);
      if (link.up) return;
      trace({ rec: 'esp32-link-down', reason: linkReason(link.reason) });
      this.joined = false;
      this.eventQueue.push({ kind: 'disassociated', reason: link.reason });
      this.queue.close();
      this.eventQueue.close();
    }
  }
}

function linkReason(reason: number): string {
  if (reason === LINK_TIMEOUT) return 'timed out waiting for the association';
  if (reason === LINK_KEY_FAILED) return 'the CCMP key would not install';
  return `reason 0x${reason.toString(16)}`;
}

/** A locally-administered unicast address, the rule `esp32_wlan._random_mac` uses. */
function randomLocalMac(): MacAddress {
  const mac = crypto.getRandomValues(new Uint8Array(6));
  mac[0] = (mac[0]! & 0xfc) | 0x02;
  return mac as MacAddress;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms);
    function done(): void {
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      resolve();
    }
    signal?.addEventListener('abort', done, { once: true });
  });
}

/** The same contract as `linux.ts`'s: a consumer's signal ends its own iteration, not the queue. */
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
