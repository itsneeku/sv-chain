/**
 * The Pia session a joiner runs once `@sv-chain/ldn`'s `StaNetwork` has it associated, authenticated and
 * IP-configured: Net/Session handshake, the eleven-stream opening burst, reliable-channel acks, and a
 * generic record exchange other code (the leak, later the ACK overflow and bootstrap) rides on.
 *
 * Trimmed to what getting seated and exchanging Port-2 records needs: no identity records (they read `data/records/*.bin` off disk,
 * and this module makes no OS calls — `@sv-chain/pia`'s `identity.ts` drops them for the same reason), no
 * Union Circle game-level scene messages (pokeldn's `sv.circle`, a different, larger layer).
 */
import { connect, gameChannel, pia6, port2, reliable, streams, udp } from '../pia/index.ts';
import { TransientError } from '../engine/index.ts';
import { ETH_P_IPV4, type InboundFrame, type MacAddress, type Station } from '../radio/index.ts';
import { trace } from '../log.ts';
import { withEthernetHeader } from './ethernet.ts';
import { SendWindow } from './sendWindow.ts';

/** The fixed UDP port both sides of a Scarlet/Violet Pia session send from and to (pokeldn's SV notes). */
export const PIA_PORT = 12345;
/**
 * The variable id we ask for. The Python stacks this was ported from both hardcode `0xC493`,
 * and that is what makes a lobby single-use: leaving does not free our station (the console never answers the
 * type-3 leave), so the next join collides with the one we left behind and draws status 10.
 *
 * `0x6d5aa4` reaches status 10 two ways — a station with a *different* constant id already holding
 * our variable id (`LAB_71006d6068`'s loop), or our own (constant, variable) pair already being a
 * session member. Our constant id comes from the adapter's MAC and does not move between runs, so
 * a fixed variable id matches the stale station on both. A fresh one each run should miss both.
 *
 * Drawn per session rather than fixed for that reason; `ourVar` still pins it when a caller needs
 * a known value (the replay test does).
 */
function randomVariableId(): number {
  const bytes = new Uint8Array(2);
  crypto.getRandomValues(bytes);
  // Never 0: the packet header uses 0 as "no station yet" (`sendJoin` sends dstVar 0).
  return (((bytes[0] as number) << 8) | (bytes[1] as number) || 0xc493) & 0xffff;
}
const CLOCK_REQUEST = new Uint8Array(18);

/** RTT and the two broadcast-reliable bands address the session pseudo-station in the packet
 * header and carry the real destination's variable id in the plaintext footer instead
 * — the mesh-addressed protocols below. */
const MESH_DESTINATION = 0x0001;
const MESH_ADDRESSED_PROTOCOLS = new Set<number>([pia6.PROTO_RTT, pia6.PROTO_BROADCAST_RELIABLE, pia6.PROTO_STREAM_BROADCAST_RELIABLE]);
/**
 * A record we already hold is acked at most this often per stream; a new one is acked at once
 * (0.05 s; pokeldn's SV notes, "The retail acknowledgement").
 */
const REPEAT_ACK_GAP_MS = 50;
/** How long a sent record may go unacknowledged before we send it again. */
const IDENTITY_RESEND_MS = 4000;
/** A leaving station resends its type-3 on a 500 ms deadline, four sends at most (`0x6db6a0`, `0x6db8e8`). */
const LEAVE_REPEAT_MS = 500;
const LEAVE_SENDS = 4;

export interface GuestSessionOptions {
  ourVar?: number;
  openDelayMs?: number;
  ackPeriodMs?: number;
  sendClockRequest?: boolean;
}

export type SeatVia = 'join_response' | 'station_update';

export interface SeatInfo {
  via: SeatVia;
  sequenceId: number;
  hostVar: number;
  ourVar: number;
}

type RecordHandler = (body: Uint8Array) => void;

function recordKey(protocol: number, port: number): string {
  return `${protocol}:${port}`;
}

export class GuestSession {
  private readonly station: Station;
  private readonly keys: pia6.SessionKeys;
  private readonly hostIp: string;
  private readonly hostMac: MacAddress;
  private readonly ourIp: string;
  private readonly ourMac: MacAddress;
  private readonly hostConst: Uint8Array;
  private readonly ourConst: Uint8Array;
  private readonly options: Required<GuestSessionOptions>;

  private ourVar: number;
  private hostVar: number | null = null;
  private ourVarAssigned = false;
  /** Set when the console answers our leave with its type 4; `sendLeave` stops resending on it. */
  private leaveAnswered = false;
  private leaveResolve: (() => void) | null = null;
  private readonly ourSeq = new Map<string, number>();
  // What we have received on each 0x80/0x81 stream, the peer's own lowest pending there, and when
  // we last acked it. A bulk ack states the contiguous run plus a mask, so it has to be built from
  // everything received so far: one sequence id on its own acknowledges nothing past id 1, and the
  // console then resends its whole pending set every round, forever (pokeldn's SV notes, "a flood of
  // retransmits").
  private readonly streamGot = new Map<string, Set<number>>();
  private readonly peerLowest = new Map<string, number>();
  private readonly lastAckAt = new Map<string, number>();
  /** Our identity records, until the console acknowledges them; 4 s. */
  private readonly identityWindow = new SendWindow(IDENTITY_RESEND_MS);
  private resendTimer: ReturnType<typeof setInterval> | undefined;
  /** Streams to acknowledge once the current packet's messages are all handled: one ack per stream per packet. */
  private ackDue = new Set<string>();
  private channelTableBytes: Uint8Array | null = null;
  private openingSent = false;
  private ackTimer: ReturnType<typeof setInterval> | undefined;
  private joinSequence: number | null = null;
  private pendingUpdate: connect.ParsedSessionUpdate | null = null;

  private readonly handlers = new Map<string, RecordHandler[]>();
  private readonly abort = new AbortController();
  private loop: Promise<void> | undefined;
  private seatResolve!: (info: SeatInfo) => void;
  readonly seated: Promise<SeatInfo>;

  // The port-2 channel is not ours to open: the console announces on 0x80 port 2
  // and a joiner answers with a type-3 join on 0x7c port 2 (pokeldn's SV notes, "Port 2").
  private port2Joined = false;
  private port2Resolve!: (key: number | bigint) => void;
  readonly port2Open: Promise<number | bigint>;

  // The console's own channel table on 0x7c port 1 is the moment the game
  // channel exists for us; a live capture has it 0.089 s after the seat, and
  // everything the leak sends on port 2 depends on it. A run where it never
  // arrives is a run where the leak has nothing to talk to — which is far more
  // useful to report than a silent empty reply set.
  private channelTableResolve!: (table: Uint8Array) => void;
  readonly gameChannelOpen: Promise<Uint8Array>;

  constructor(
    station: Station,
    keys: pia6.SessionKeys,
    hostIp: string,
    hostMac: MacAddress,
    ourIp: string,
    ourMac: MacAddress,
    options: GuestSessionOptions = {},
  ) {
    this.station = station;
    this.keys = keys;
    this.hostIp = hostIp;
    this.hostMac = hostMac;
    this.ourIp = ourIp;
    this.ourMac = ourMac;
    this.hostConst = connect.ldnConstantId(hostMac);
    this.ourConst = connect.ldnConstantId(ourMac);
    this.options = {
      ourVar: options.ourVar ?? randomVariableId(),
      openDelayMs: options.openDelayMs ?? 20,
      ackPeriodMs: options.ackPeriodMs ?? 1000,
      sendClockRequest: options.sendClockRequest ?? true,
    };
    this.ourVar = this.options.ourVar;
    this.seated = new Promise((resolve) => {
      this.seatResolve = resolve;
    });
    this.port2Open = new Promise((resolve) => {
      this.port2Resolve = resolve;
    });
    this.gameChannelOpen = new Promise((resolve) => {
      this.channelTableResolve = resolve;
    });
  }

  /**
   * Starts the background frame loop. The opening burst does not go out here: a retail joiner
   * sends its eleven acks and its two stream opens `openDelayMs` after the *seat*
   * — the opening is gated on the seat, not on the association. Sent earlier, the opens reach a
   * console that has not yet registered us as a station on those windows, are dropped, and are
   * never resent — and the console then never sends its own identity block, which it puts on
   * 0x81 port 0 about 0.1 s after the joiner's stream open (pokeldn's SV notes, "The records").
   */
  start(): void {
    this.loop = this.runLoop();
  }

  /** Subscribe to decoded application-data payloads on one (protocol, port); returns an unsubscribe. */
  onRecord(protocol: number, port: number, handler: RecordHandler): () => void {
    const key = recordKey(protocol, port);
    const list = this.handlers.get(key) ?? [];
    list.push(handler);
    this.handlers.set(key, list);
    return () => {
      const current = this.handlers.get(key);
      if (!current) return;
      const index = current.indexOf(handler);
      if (index >= 0) current.splice(index, 1);
    };
  }

  /** Waits for the seat, or rejects with `TransientError` after `timeoutMs` (the caller should rescan and retry). */
  async waitSeated(timeoutMs: number): Promise<SeatInfo> {
    const timeout = new Promise<never>((_, reject) => {
      setTimeout(() => reject(new TransientError(`not seated within ${timeoutMs} ms`)), timeoutMs);
    });
    return Promise.race([this.seated, timeout]);
  }

  /** A reliable 0x7c channel message on `port`, framed the way a retail joiner opens/continues one. */
  async sendChannel(port: number, payload: Uint8Array): Promise<number> {
    const seq = this.nextSeq(pia6.PROTO_RELIABLE, port);
    const body = gameChannel.buildOpen(payload, seq, seq === 1);
    await this.sendOut(body, this.hostVar ?? 0, pia6.PROTO_RELIABLE, port);
    return seq;
  }

  /**
   * Sends an already-framed reliable message on a stream, for callers that build
   * their own body (the identity records carry their own sequence ids and flags,
   * so they cannot go through `sendChannel`'s framing).
   */
  async sendStream(protocol: number, port: number, body: Uint8Array, sequenceId?: number): Promise<void> {
    const key = recordKey(protocol, port);
    // Keep it until the console's bulk ack names it. One record lost on the air
    // otherwise stalls the console's lowest-pending on that stream for good, and
    // a station whose records never complete is never announced — no player.
    if (sequenceId !== undefined) this.identityWindow.sent(key, sequenceId, body);
    await this.sendOut(body, this.hostVar ?? 0, protocol, port);
  }

  /** Where a stream's own lowest-pending stands: the oldest record still unacknowledged, else the next id we would use. */
  private lowestPendingFor(key: string): number {
    return this.identityWindow.lowest(key, this.ourSeq.get(key) ?? 1);
  }

  /** Marks where a stream's sequence has reached, once every record on it has gone out. */
  streamReached(protocol: number, port: number, nextSequenceId: number): void {
    this.ourSeq.set(recordKey(protocol, port), nextSequenceId);
  }

  /**
   * Encrypts and sends one already-complete Pia message — a plaintext that
   * already carries its own ProtocolMessage header — as a single unicast packet
   * to the host. Bug 2's forged reliable-ACK rides on this: `buildForgedAckMessage`
   * builds the whole message (header + reliable header + ACK body), so unlike
   * `sendChannel`/`sendStream` this must NOT add another ProtocolMessage header.
   * Same crypto and radio path as every other send here (`sendOut`'s tail); the
   * only difference is that the body is the whole message, not a payload to wrap.
   * `ack_send` addresses the unicast ACK to the host's variable id, so this does
   * too.
   */
  async sendRawMessage(message: Uint8Array): Promise<void> {
    if (!this.ourVar) throw new Error('no source variable id yet; wait for the seat before a raw send');
    const packet = pia6.buildPacket(this.keys.sessionKey, this.keys.networkId, this.ourIp, message, {
      dstVar: this.hostVar ?? 0,
      srcVar: this.ourVar,
      packetId: 0,
      nonce8: randomBytes(8),
      footerIds: [],
    });
    const ipPacket = udp.buildUdp(this.ourIp, this.hostIp, PIA_PORT, PIA_PORT, packet);
    trace({ rec: 'pia-out-raw', bytes: message.length });
    await this.station.send({ source: this.ourMac, target: this.hostMac, etherType: ETH_P_IPV4, payload: ipPacket });
  }

  /**
   * Leaves the seat the way `LeaveMeshJob` does: send the type-3 leave request, give the console
   * 500 ms to answer with its type 4, resend on expiry, four sends at most (`0x6db590`/`0x6db7b0`;
   * pokeldn's SV notes, Leaving).
   *
   * Sending it once and tearing the radio down does not end the seat. The console keeps our station
   * in its table, and the next join collides with it: `0x6d5aa4` finds our constant id but no
   * longer agrees about our variable id, and answers status 10 instead of seating us. That is why
   * a lobby would not take us again until it was rebuilt.
   */
  private async sendLeave(): Promise<void> {
    if (this.hostVar === null) return;
    this.leaveAnswered = false;
    for (let send = 0; send < LEAVE_SENDS && !this.leaveAnswered; send += 1) {
      const leave = connect.buildSessionLeaveV11(this.ourConst, this.ourVar, this.ourIp);
      // The host answers only after matching all four of the type-3 handler's gates (`0x6d7894`):
      // the message is 24 or 36 bytes, a station exists for this constant id, its address matches,
      // and its variable id matches. Record what we sent so an unanswered leave says which one.
      if (send === 0) {
        trace({
          rec: 'leave-sent',
          bytes: leave.length,
          ourVar: this.ourVar,
          varAssigned: this.ourVarAssigned,
          ourIp: this.ourIp,
          hex: Buffer.from(leave).toString('hex'),
        });
      }
      await this.sendOut(leave, this.hostVar, pia6.PROTO_SESSION, 0);
      const answered = await new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => resolve(this.leaveAnswered), LEAVE_REPEAT_MS);
        this.leaveResolve = () => {
          clearTimeout(timer);
          resolve(true);
        };
      });
      this.leaveResolve = null;
      if (answered) break;
    }
    trace({ rec: 'left-seat', answered: this.leaveAnswered });
  }

  async close(): Promise<void> {
    try {
      await this.sendLeave();
    } catch {
      // Best-effort: a console that already dropped us, or one we never finished joining, has nothing to answer.
    }
    if (this.ackTimer !== undefined) clearInterval(this.ackTimer);
    if (this.resendTimer !== undefined) clearInterval(this.resendTimer);
    this.abort.abort();
    await this.loop;
  }

  // --- outbound -----------------------------------------------------------

  private nextSeq(protocol: number, port: number): number {
    const key = recordKey(protocol, port);
    const seq = this.ourSeq.get(key) ?? 1;
    this.ourSeq.set(key, seq + 1);
    return seq;
  }

  private async sendOut(body: Uint8Array, dstVar: number, protocol: number, port: number, flags = 0): Promise<void> {
    // A message flagged ZLIB is inflated before the station is resolved, so the
    // body has to actually be a zlib stream. A raw body under flag 0xA0 fails
    // there and the console drops the message without ever counting the ack —
    // it then resends its own records forever and never announces us
    // (pokeldn's SV notes, "The flag that makes the host count an acknowledgement").
    const sent = flags & pia6.MESSAGE_FLAG_ZLIB && body.length ? await streams.compress(body) : body;
    const message = pia6.buildMessage(sent, protocol, { port, messageFlags: flags });
    const mesh = MESH_ADDRESSED_PROTOCOLS.has(protocol);
    const packet = pia6.buildPacket(this.keys.sessionKey, this.keys.networkId, this.ourIp, message, {
      dstVar: mesh ? MESH_DESTINATION : dstVar,
      srcVar: this.ourVar,
      packetId: 0,
      nonce8: randomBytes(8),
      footerIds: mesh ? [dstVar] : [],
    });
    const ipPacket = udp.buildUdp(this.ourIp, this.hostIp, PIA_PORT, PIA_PORT, packet);
    trace({ rec: 'pia-out', protocol, port, bytes: sent.length, zlib: sent !== body || undefined });
    await this.station.send({ source: this.ourMac, target: this.hostMac, etherType: ETH_P_IPV4, payload: ipPacket });
  }

  private sendJoin(): void {
    const body = pia6.buildSessionJoinRetail(this.ourConst, this.ourVar, this.ourIp, this.hostConst, this.hostVar ?? 0, ' ', randomBytes(4));
    void this.sendOut(body, 0, pia6.PROTO_SESSION, 0, pia6.MESSAGE_FLAG_SKIP_SOURCE_CHECK);
  }

  /** The seat is what gates the opening burst and the periodic acks; both seat paths come here. */
  private onSeated(info: SeatInfo): void {
    this.seatResolve(info);
    setTimeout(() => {
      if (!this.abort.signal.aborted) this.sendOpening();
    }, this.options.openDelayMs);
  }

  private sendOpening(): void {
    if (this.openingSent) return;
    this.openingSent = true;
    const now = Date.now();
    for (const [protocol, port] of streams.everyStream()) {
      const ack = streams.buildAck(new Map(), 1, streams.JOINER_INDEX, { unknown0: 1, entryCount: streams.ACK_ENTRIES, destinationBits: 3 });
      void this.sendOut(ack, this.hostVar ?? 0, protocol, port, streams.MESSAGE_FLAGS_ACK);
      this.lastAckAt.set(recordKey(protocol, port), now);
      const openPorts = streams.OPEN_PORTS[streams.JOINER_INDEX];
      if (openPorts && protocol === streams.PROTOCOL_STREAM && (openPorts[0] === port || openPorts[1] === port)) {
        this.ourSeq.set(recordKey(protocol, port), 2);
        void this.sendOut(streams.buildOpen(port, streams.JOINER_INDEX), this.hostVar ?? 0, protocol, port, streams.MESSAGE_FLAGS_DATA);
      }
    }
    // From here on every stream the console uses is acked again on a timer, as a retail joiner does
    // (1 s by default), so a stream with nothing new on it stays alive.
    this.ackTimer = setInterval(() => {
      const due = Date.now();
      for (const [key, at] of [...this.lastAckAt]) {
        if (due - at >= this.options.ackPeriodMs) this.sendStreamAck(key);
      }
    }, Math.max(50, Math.floor(this.options.ackPeriodMs / 4)));

    // Anything the console has not acknowledged goes out again. A resend keeps
    // its original sequence id — a new one would leave a hole the console waits
    // on forever.
    this.resendTimer = setInterval(() => {
      for (const { stream, sequenceId, body } of this.identityWindow.due()) {
        const [protocolText, portText] = stream.split(':');
        trace({ rec: 'record-resend', stream, seq: sequenceId });
        this.identityWindow.sent(stream, sequenceId, body);
        void this.sendOut(body, this.hostVar ?? 0, Number(protocolText), Number(portText));
      }
    }, Math.max(250, Math.floor(IDENTITY_RESEND_MS / 4)));
  }

  /**
   * Drops from the send window whatever the console's bulk ack says it now holds.
   * A bulk ack is not application data, so this runs before that early return —
   * missing it is how records stay pending forever even though they arrived.
   * Entry `JOINER_INDEX` is the one about us.
   */
  private releaseAcknowledged(key: string, parsed: reliable.ParsedHeader): void {
    if (parsed.sequenceId !== reliable.ACK_SEQUENCE) return;
    let entries;
    try {
      ({ entries } = reliable.parseAckPayload(parsed.payload));
    } catch {
      return; // a malformed ack releases nothing; the resend timer covers us
    }
    const entry = entries[streams.JOINER_INDEX];
    if (!entry) return;
    const released = this.identityWindow.acked(key, entry.ackId, entry.mask);
    if (released.length > 0) {
      trace({ rec: 'records-acked', stream: key, released: released.length, through: entry.ackId, stillPending: this.identityWindow.hasPending });
    }
  }

  /** The bulk ack for one 0x80/0x81 stream, built from everything received on it so far. */
  private sendStreamAck(key: string): void {
    const [protocolText, portText] = key.split(':');
    const protocol = Number(protocolText);
    const port = Number(portText);
    const [through, mask] = streams.ackPosition(this.streamGot.get(key) ?? [], this.peerLowest.get(key) ?? 1);
    const ack = streams.buildAck(new Map([[streams.HOST_INDEX, through]]), this.lowestPendingFor(key), streams.JOINER_INDEX, {
      entryCount: streams.ACK_ENTRIES,
      destinationBits: 3,
      masks: new Map([[streams.HOST_INDEX, mask]]),
    });
    this.lastAckAt.set(key, Date.now());
    void this.sendOut(ack, this.hostVar ?? 0, protocol, port, streams.MESSAGE_FLAGS_ACK);
  }

  private sendUpdateAck(update: connect.ParsedSessionUpdate): void {
    if (update.sequenceId < (this.joinSequence ?? 0)) return;
    const ack = connect.buildSessionUpdateAckV11(this.ourConst, update.sequenceId);
    void this.sendOut(ack, this.hostVar ?? 0, pia6.PROTO_SESSION, 0);
  }

  // --- inbound --------------------------------------------------------------

  private async runLoop(): Promise<void> {
    for await (const inbound of this.station.frames(this.abort.signal)) {
      if (inbound.etherType !== ETH_P_IPV4) continue;
      this.handleFrame(inbound);
    }
  }

  private handleFrame(inbound: InboundFrame): void {
    const framed = withEthernetHeader(inbound.source, inbound.target, inbound.payload);
    // Match on who sent it and the port, never on the destination address. The console
    // sends its session traffic to the subnet broadcast (169.254.<n>.255), so filtering
    // on our own unicast address discards every inbound packet — measured on hardware,
    // and the reference's own filter checks source and port for exactly this reason.
    const parsed = udp.parseIpv4UdpFrame(framed, { srcIp: this.hostIp, dstPort: PIA_PORT });
    if (!parsed || !pia6.isPia6(parsed.payload)) return;
    const { header, plaintext, footerIds } = pia6.parsePacket(this.keys.sessionKey, parsed.srcIp, this.keys.networkId, parsed.payload);
    if (plaintext === null) return;

    if (this.hostVar === null) {
      this.hostVar = header.srcVar;
      // A host that already holds the id we asked for drops a join sourced from its own id
      // (seen on an emulator). Redraw until it is neither 0 nor the host's.
      // Matters more now the id is random: a fixed 0xC493 almost never collided.
      if (!this.ourVarAssigned && this.ourVar === this.hostVar) {
        let replacement = this.ourVar;
        while (replacement === 0 || replacement === this.hostVar) replacement = randomVariableId();
        trace({ rec: 'var-redrawn', from: this.ourVar, to: replacement, reason: 'the host holds it' });
        this.ourVar = replacement;
      }
    }
    if (!this.ourVarAssigned) {
      for (const id of footerIds) {
        if (id !== 0 && id !== this.hostVar) {
          trace({ rec: 'var-assigned', from: this.ourVar, to: id, footerIds: [...footerIds] });
          this.ourVar = id;
          this.ourVarAssigned = true;
          break;
        }
      }
    }

    let messages: pia6.PiaMessage[];
    try {
      messages = pia6.parseMessages(plaintext);
    } catch {
      return;
    }
    // One bundled packet can carry many pia6 messages (the type-9 flood is one such packet); a
    // malformed one must not stop the rest, or a single bad message loses every sibling in it.
    this.ackDue.clear();
    for (const message of messages) {
      try {
        this.handleMessage(message);
      } catch {
        // skip this message only
      }
    }
    // One ack per stream per packet: a packet carries up to fourteen records, and one ack each
    // nearly fills what the radio can transmit (pokeldn's SV notes).
    for (const key of this.ackDue) this.sendStreamAck(key);
    this.ackDue.clear();
  }

  private handleMessage(message: pia6.PiaMessage): void {
    trace({ rec: 'pia-in', protocol: message.protocol, port: message.port, bytes: message.payload.length });
    switch (message.protocol) {
      case pia6.PROTO_NET:
        this.handleNet(message.payload);
        return;
      case pia6.PROTO_SESSION:
        if (message.payload.length) this.handleSession(message.payload);
        return;
      case pia6.PROTO_RTT:
        if (message.payload.length && message.payload[0] === 0 && this.hostVar !== null) {
          void this.sendOut(streams.buildRttResponse(message.payload, this.hostVar), this.hostVar, pia6.PROTO_RTT, 0);
        }
        return;
      case pia6.PROTO_RELIABLE:
        if (message.payload.length >= reliable.HEADER_SIZE) this.handleChannel(message.port, message.payload);
        return;
      case pia6.PROTO_BROADCAST_RELIABLE:
      case pia6.PROTO_STREAM_BROADCAST_RELIABLE:
        if (message.payload.length >= reliable.HEADER_SIZE) this.handleBroadcastReliable(message.protocol, message.port, message.payload);
        return;
      default:
        return;
    }
  }

  private handleNet(payload: Uint8Array): void {
    if (payload.length <= 1) return;
    if (payload[0] === 1 && payload[1] === connect.NET_START_HOST_MIGRATION) return; // the host is leaving; our caller sees it via a dropped station.
    const request = connect.parseNetConnRequest(payload);
    if (request) {
      const [statedVar, , seqid] = request;
      if (this.hostVar === null) this.hostVar = statedVar;
      void this.sendOut(connect.buildNetResponse(seqid), 0, pia6.PROTO_NET, 0, pia6.MESSAGE_FLAG_SKIP_SOURCE_CHECK);
      this.sendJoin();
      return;
    }
    if (payload.length >= 8 && payload[0] === 1 && payload[1] === connect.NET_UPDATE_PROPERTY) {
      const seq = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(4, false);
      void this.sendOut(connect.buildNetPropertyAck(seq), 0, pia6.PROTO_NET, 0, pia6.MESSAGE_FLAG_SKIP_SOURCE_CHECK);
    }
  }

  private handleSession(payload: Uint8Array): void {
    const kind = payload[0];
    if (kind === connect.SESSION_JOIN_RESPONSE) {
      const response = connect.parseSessionJoinResponseV11(payload);
      // A seat we do not take is the hardest failure to read afterwards: the console answered and
      // we walked away. Record why (pokeldn's SV notes "What decides a seat": status 3 a version mismatch,
      // 4 a host-side listener refusing, 5 a closed session).
      // A status-1 answer that arrives once we are already seated is the console repeating itself,
      // not a refusal — logging it as one cries wolf in every healthy capture.
      if (!response || response.status !== 1) {
        trace({
          rec: 'join-response-refused',
          status: response?.status ?? null,
          parsed: response !== null,
          alreadySeated: this.joinSequence !== null,
          hex: Buffer.from(payload).toString('hex'),
        });
      }
      if (response && response.status === 1 && this.joinSequence === null) {
        this.joinSequence = response.sequenceId;
        this.onSeated({ via: 'join_response', sequenceId: response.sequenceId, hostVar: this.hostVar ?? 0, ourVar: this.ourVar });
        if (this.options.sendClockRequest && this.hostVar !== null) void this.sendOut(CLOCK_REQUEST, this.hostVar, pia6.PROTO_CLONE_CLOCK, 0);
        if (this.pendingUpdate) {
          this.sendUpdateAck(this.pendingUpdate);
          this.pendingUpdate = null;
        }
      }
      return;
    }
    if (kind === connect.SESSION_LEAVE_RESPONSE) {
      // 17 bytes: type, a u32 the host draws fresh, then our own location id copied back
      // (`0x6d7894`). The host writes it only once it has found our station by constant id and
      // variable id — so this, not the send, is what says we are out of its table.
      this.leaveAnswered = true;
      this.leaveResolve?.();
      return;
    }
    if (kind === connect.SESSION_UPDATE) {
      const update = connect.parseSessionUpdateV11(payload, 0);
      if (!update) return;
      const named = update.stations.some((s) => s.variableId === this.ourVar);
      if (named && this.joinSequence === null) {
        this.joinSequence = update.sequenceId;
        this.onSeated({ via: 'station_update', sequenceId: update.sequenceId, hostVar: this.hostVar ?? 0, ourVar: this.ourVar });
        if (this.options.sendClockRequest && this.hostVar !== null) void this.sendOut(CLOCK_REQUEST, this.hostVar, pia6.PROTO_CLONE_CLOCK, 0);
      }
      if (this.joinSequence === null) this.pendingUpdate = update;
      else this.sendUpdateAck(update);
      return;
    }
    // SESSION_JOIN_ACK and SESSION_START_HOST_MIGRATION need no response from us: the former
    // only confirms the host saw our join, the latter is handled by the caller watching for the
    // station to drop (see this file's header).
    trace({ rec: 'session-unhandled', kind: kind ?? null, bytes: payload.length });
  }

  private handleChannel(port: number, payload: Uint8Array): void {
    let parsed: reliable.ParsedHeader;
    try {
      parsed = reliable.parse(payload);
    } catch {
      return;
    }
    if (!(parsed.flags & reliable.FLAG_APPLICATION_DATA)) return;
    if (port === 1 && parsed.flags & reliable.FLAG_IS_INITIALIZED && this.channelTableBytes === null) {
      this.channelTableBytes = parsed.payload;
      void this.sendChannel(1, parsed.payload); // mirror the table back, as a retail joiner does
      trace({ rec: 'game-channel-open', tableBytes: parsed.payload.length });
      this.channelTableResolve(parsed.payload);
    }
    this.dispatch(pia6.PROTO_RELIABLE, port, parsed.payload);
    const ack = gameChannel.buildAck(parsed.sequenceId + 1, this.ourSeq.get(recordKey(pia6.PROTO_RELIABLE, port)) ?? 1);
    void this.sendOut(ack, this.hostVar ?? 0, pia6.PROTO_RELIABLE, port);
  }

  private handleBroadcastReliable(protocol: number, port: number, payload: Uint8Array): void {
    let parsed: reliable.ParsedHeader;
    try {
      parsed = reliable.parse(payload);
    } catch {
      return;
    }
    const key = recordKey(protocol, port);
    // Ids below the peer's own lowest pending count as held, so it belongs in every ack we build
    // for this stream — including the ones its bulk acks carry, which is why this runs first.
    this.peerLowest.set(key, Math.max(this.peerLowest.get(key) ?? 1, parsed.lowestPending));
    this.releaseAcknowledged(key, parsed);
    if (!(parsed.flags & reliable.FLAG_APPLICATION_DATA)) return;
    const body = parsed.payload;
    if (parsed.flags & reliable.FLAG_ZLIB) {
      streams.decompress(body).then(
        (plain) => {
          this.handlePort2Announce(protocol, port, plain);
          this.dispatch(protocol, port, plain);
        },
        () => {},
      );
    } else {
      this.handlePort2Announce(protocol, port, body);
      this.dispatch(protocol, port, body);
    }
    const got = this.streamGot.get(key) ?? new Set<number>();
    const repeat = got.has(parsed.sequenceId);
    got.add(parsed.sequenceId);
    this.streamGot.set(key, got);
    if (!this.lastAckAt.has(key)) this.lastAckAt.set(key, 0);
    // A new record is acked at once; one we already hold at most once per gap. Without the gap a
    // console resending a pending set draws one ack per record, hundreds a second.
    const heldOff = repeat && Date.now() - (this.lastAckAt.get(key) ?? 0) < REPEAT_ACK_GAP_MS;
    if (!heldOff) this.ackDue.add(key);
  }

  /**
   * Answers the console's port-2 announcement with the type-3 join a retail
   * joiner sends. Without it the console never opens the port-2 channel to us
   * and every later port-2 record is dropped unanswered — which is exactly what
   * a leak returning no type-9 replies looks like.
   */
  private handlePort2Announce(protocol: number, port: number, body: Uint8Array): void {
    if (this.port2Joined) return;
    if (protocol !== pia6.PROTO_BROADCAST_RELIABLE || port !== 2) return;
    if (body[0] !== port2.TYPE_ANNOUNCE) return;
    this.port2Joined = true;
    const key = port2.announceKey(body) ?? 0;
    trace({ rec: 'port2-join', key: typeof key === 'bigint' ? `0x${key.toString(16)}` : key });
    void this.sendChannel(2, port2.buildJoin(Number(key)));
    this.port2Resolve(key);
  }

  private dispatch(protocol: number, port: number, body: Uint8Array): void {
    const handlers = this.handlers.get(recordKey(protocol, port));
    if (!handlers) return;
    for (const handler of [...handlers]) handler(body);
  }
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}
