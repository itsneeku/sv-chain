/**
 * An offline `RadioDriver` fed by a JSONL capture of a live run, so this package's join
 * orchestration can be driven to "seated" and through a leak exchange with no console and no radio.
 *
 * Two different kinds of truth feed it, and they are not the same kind of proof:
 *  - The LDN scan/authentication/advertisement layer (`@sv-chain/ldn`'s already-proven `StaNetwork`) is
 *    simulated with a self-consistent synthetic `KeyDerivation` (the same approach `@sv-chain/ldn`'s own
 *    `test/ldn/fixtures.ts` uses): this exercises the real code path, but does not re-prove it
 *    against a real radio.
 *  - The Pia session layer (this package's own `GuestSession`, the actual "missing middle") replays
 *    the capture's real `"in"` records verbatim: real encrypted bytes a console sent on hardware,
 *    decrypted with the session key `pia6.sessionKeys(ssid, GAME_KEY)` derives from the capture's own
 *    SSID and the public (not secret) SV game key. That half of the gate is byte-for-byte real.
 */
import { readFileSync } from 'node:fs';
import {
  CHANNEL_BANDS,
  decodeAuthenticationFrame,
  emptyParticipant,
  encodeAdvertisementFrame,
  encodeAuthenticationFrame,
  GAME_KEY,
  KeyDerivation,
  type AuthenticationFrame,
  type NetworkInfo,
} from '../ldn/index.ts';
import { buildAdvertisement } from '../ldn/index.ts';
import { macAddress, WLAN_EID_VENDOR_SPECIFIC, type MacAddress } from '../wire/index.ts';
import { pia6, udp } from '../pia/index.ts';
import {
  ETH_P_IPV4,
  ETH_P_LDN,
  type InboundFrame,
  type Phy,
  type RadioCapabilities,
  type RadioDriver,
  type AssociateOptions,
  type ScanResult,
  type SetKeyOptions,
  type Station,
  type StationEvent,
} from '../radio/index.ts';
import { AsyncQueue } from './asyncQueue.ts';
import { withEthernetHeader } from './ethernet.ts';

export interface ReplayCapture {
  commId: bigint;
  ssid: Uint8Array;
  channel: number;
  maxParticipants: number;
  appData: Uint8Array;
  hostIp: string;
  hostMac: MacAddress;
  ourIp: string;
  ourMac: MacAddress;
  /**
   * Real, encrypted, hardware-sent Pia6 packets, in capture order, split at the moment the capture's
   * own run sent its forged type-6 (its first `leak_sent` record's timestamp) — everything before
   * plays back as soon as the IP layer is up, and everything from the type-9 replies onward is held
   * back until this driver sees an outgoing message on 0x7c port 2, so the replay keeps real
   * cause-and-effect order even though this package's own send timing differs from the captured
   * run's. A capture with no `leak_sent` record puts everything in `before`.
   */
  inboundBefore: readonly Uint8Array[];
  inboundAfter: readonly Uint8Array[];
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Reads a capture's `scan`, `seat`, `in` and first `leak_sent` records. */
export function parseCaptureFile(path: string): ReplayCapture {
  const text = readFileSync(path, 'utf8');
  let scan: { comm_id: number; ssid: string; channel: number; max_participants: number; app_data: string } | undefined;
  let seat: { ssid: string; host_ip: string; host_mac: string; our_ip: string; our_mac: string } | undefined;
  let leakSentAt: number | undefined;
  const inbound: { t: number; bytes: Uint8Array }[] = [];

  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    const record = JSON.parse(line) as Record<string, unknown>;
    if (record['rec'] === 'scan' && !scan) scan = record as never;
    else if (record['rec'] === 'seat' && !seat) seat = record as never;
    else if (record['rec'] === 'in') inbound.push({ t: record['t'] as number, bytes: fromHex(record['hex'] as string) });
    else if (record['rec'] === 'leak_sent' && leakSentAt === undefined) leakSentAt = record['t'] as number;
  }
  if (!scan) throw new Error(`${path} has no "scan" record`);
  if (!seat) throw new Error(`${path} has no "seat" record`);

  const split = leakSentAt ?? Infinity;
  return {
    commId: BigInt(scan.comm_id),
    ssid: fromHex(scan.ssid),
    channel: scan.channel,
    maxParticipants: scan.max_participants,
    appData: fromHex(scan.app_data),
    hostIp: seat.host_ip,
    hostMac: macAddress(fromHex(seat.host_mac)),
    ourIp: seat.our_ip,
    ourMac: macAddress(fromHex(seat.our_mac)),
    inboundBefore: inbound.filter((r) => r.t < split).map((r) => r.bytes),
    inboundAfter: inbound.filter((r) => r.t >= split).map((r) => r.bytes),
  };
}

const SCENE_ID = 5; // Union Circle
const REPLAY_VERSION = 4;
const CAPABILITIES: RadioCapabilities = { quirks: ['replay'] };

/** The same shape of keys a caller passes `joinUnionCircle({ keys })`; any well-formed 16-byte
 * values work offline (`test/ldn/fixtures.ts` takes the same approach), but the
 * driver and the joiner must derive from the *same* keys, or decoding fails silently. */
export function syntheticKeys(): Map<string, Uint8Array> {
  return new Map([
    ['aes_kek_generation_source', crypto.getRandomValues(new Uint8Array(16))],
    ['aes_key_generation_source', crypto.getRandomValues(new Uint8Array(16))],
    ['master_key_00', crypto.getRandomValues(new Uint8Array(16))],
  ]);
}

function baseNetworkInfo(capture: ReplayCapture): NetworkInfo {
  return {
    protocol: 1,
    address: capture.hostMac,
    band: CHANNEL_BANDS.get(capture.channel) ?? 2,
    channel: capture.channel,
    localCommunicationId: capture.commId,
    sceneId: SCENE_ID,
    ssid: capture.ssid,
    version: REPLAY_VERSION,
    serverRandom: new Uint8Array(16).fill(0x11),
    securityMode: 1,
    appVersion: 21,
    acceptPolicy: 0,
    maxParticipants: capture.maxParticipants,
    numParticipants: 1,
    participants: [
      { ipAddress: capture.hostIp, macAddress: capture.hostMac, connected: true, name: new Uint8Array(0), appVersion: 21, platform: 1 },
      ...Array.from({ length: 7 }, () => emptyParticipant()),
    ],
    applicationData: capture.appData,
    challenge: 0n,
    nonce: new Uint8Array([1, 2, 3, 4]),
  };
}

class ReplayStation implements Station {
  readonly address: MacAddress;
  /** The capture's recorded host, standing in for what a CONNECT reply would give. */
  hostAddress: MacAddress | undefined = undefined;

  async addNeighbor(): Promise<void> {
    // No kernel to tell; the capture already fixes who is who.
  }
  readonly capabilities = CAPABILITIES;
  private readonly capture: ReplayCapture;
  private readonly keyDerivation: KeyDerivation;
  private readonly network: NetworkInfo;
  private readonly frameQueue = new AsyncQueue<InboundFrame>();
  private readonly eventQueue = new AsyncQueue<StationEvent>();
  private readonly piaKeys: pia6.SessionKeys;
  private beforePlayed = false;
  private afterPlayed = false;
  readonly sent: InboundFrame[] = [];

  constructor(capture: ReplayCapture, keyDerivation: KeyDerivation) {
    this.capture = capture;
    this.keyDerivation = keyDerivation;
    this.address = capture.ourMac;
    this.hostAddress = capture.hostMac;
    this.network = baseNetworkInfo(capture);
    this.piaKeys = pia6.sessionKeys(capture.ssid, GAME_KEY);
  }

  async scan(_options: { channels: readonly number[]; dwellMs: number; signal?: AbortSignal }): Promise<ScanResult[]> {
    const frame = buildAdvertisement(this.network);
    const bytes = encodeAdvertisementFrame(frame, this.keyDerivation);
    return [
      {
        bssid: this.capture.hostMac,
        ssid: this.capture.ssid,
        channel: this.capture.channel,
        elements: [{ id: WLAN_EID_VENDOR_SPECIFIC, bytes }],
      },
    ];
  }

  async associate(_options: AssociateOptions): Promise<void> {}
  async disassociate(): Promise<void> {}
  async setKey(_options: SetKeyOptions): Promise<void> {}
  async setAuthorized(): Promise<void> {}

  async configureAddress(_options: { address: string; broadcast: string; prefixLength: number }): Promise<void> {
    this.playBefore();
  }

  async send(frame: InboundFrame): Promise<void> {
    this.sent.push(frame);
    if (frame.etherType === ETH_P_LDN) {
      this.handleLdnFrame(frame);
      return;
    }
    if (frame.etherType === ETH_P_IPV4 && !this.afterPlayed && this.sentPort2(frame)) this.playAfter();
  }

  /** True once `frame` is our own outgoing message on 0x7c port 2 — the real console only starts
   * replying with type-9s once it has received the forged type-6 this represents. */
  private sentPort2(frame: InboundFrame): boolean {
    const framed = withEthernetHeader(frame.source, frame.target, frame.payload);
    const parsed = udp.parseIpv4UdpFrame(framed, { srcIp: this.capture.ourIp, dstIp: this.capture.hostIp });
    if (!parsed || !pia6.isPia6(parsed.payload)) return false;
    const { plaintext } = pia6.parsePacket(this.piaKeys.sessionKey, this.capture.ourIp, this.piaKeys.networkId, parsed.payload);
    if (plaintext === null) return false;
    try {
      return pia6.parseMessages(plaintext).some((m) => m.protocol === pia6.PROTO_RELIABLE && m.port === 2);
    } catch {
      return false;
    }
  }

  private handleLdnFrame(frame: InboundFrame): void {
    let request: AuthenticationFrame;
    try {
      request = decodeAuthenticationFrame(frame.payload, this.keyDerivation, 1);
    } catch {
      return;
    }
    if (request.payload.kind !== 'request') return;

    const response: AuthenticationFrame = {
      version: request.version,
      statusCode: 0,
      networkId: request.networkId,
      serverRandom: request.serverRandom,
      clientRandom: request.clientRandom,
      payload: { kind: 'response', platform: 1, challenge: new Uint8Array(0) },
    };
    const encoded = encodeAuthenticationFrame(response, this.keyDerivation, 1);
    this.frameQueue.put({ source: this.capture.hostMac, target: this.address, etherType: ETH_P_LDN, payload: encoded });

    // Once authenticated, StaNetwork's background dispatch loop waits for an advertisement that
    // names us; publish one naming us at the capture's real IP/MAC so the CCMP key install and
    // `configureAddress` land on exactly the values the real "in" records were encrypted for.
    const named: NetworkInfo = {
      ...this.network,
      numParticipants: 2,
      participants: [
        this.network.participants[0]!,
        { ipAddress: this.capture.ourIp, macAddress: this.address, connected: true, name: new Uint8Array(0), appVersion: 21, platform: 1 },
        ...this.network.participants.slice(2),
      ],
    };
    const advertisement = encodeAdvertisementFrame(buildAdvertisement(named), this.keyDerivation);
    this.frameQueue.put({ source: this.capture.hostMac, target: this.address, etherType: ETH_P_LDN, payload: advertisement });
  }

  private playBefore(): void {
    if (this.beforePlayed) return;
    this.beforePlayed = true;
    this.playInbound(this.capture.inboundBefore);
  }

  private playAfter(): void {
    if (this.afterPlayed) return;
    this.afterPlayed = true;
    this.playInbound(this.capture.inboundAfter);
  }

  private playInbound(records: readonly Uint8Array[]): void {
    void (async () => {
      for (const payload of records) {
        const ipPacket = udp.buildUdp(this.capture.hostIp, this.capture.ourIp, 12345, 12345, payload);
        this.frameQueue.put({ source: this.capture.hostMac, target: this.address, etherType: ETH_P_IPV4, payload: ipPacket });
        await new Promise((resolve) => setTimeout(resolve, 1));
      }
    })();
  }

  frames(signal?: AbortSignal): AsyncIterable<InboundFrame> {
    return this.frameQueue.iterate(signal);
  }

  events(signal?: AbortSignal): AsyncIterable<StationEvent> {
    return this.eventQueue.iterate(signal);
  }

  async close(): Promise<void> {
    this.frameQueue.close();
    this.eventQueue.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class ReplayRadioDriver implements RadioDriver {
  readonly name = 'replay';
  private readonly capture: ReplayCapture;
  private readonly keyDerivation: KeyDerivation;
  private station: ReplayStation | undefined;

  /** `keys` must be the same prod.keys (or synthetic, offline) map the caller later passes `joinUnionCircle({ keys })` — the driver encrypts the advertisement/authentication exchange with it, and the joiner has to decrypt with the same one. */
  constructor(capture: ReplayCapture, keys: ReadonlyMap<string, Uint8Array> = syntheticKeys()) {
    this.capture = capture;
    this.keyDerivation = new KeyDerivation(keys, 1);
  }

  async listPhys(): Promise<Phy[]> {
    return [{ name: 'replay0', driver: 'replay', capabilities: CAPABILITIES }];
  }

  async openStation(_options: { phy?: string; signal?: AbortSignal } = {}): Promise<Station> {
    this.station = new ReplayStation(this.capture, this.keyDerivation);
    return this.station;
  }

  /** What the last opened station actually sent, for assertions. */
  get sent(): readonly InboundFrame[] {
    return this.station?.sent ?? [];
  }

  async close(): Promise<void> {
    await this.station?.close();
  }
}
