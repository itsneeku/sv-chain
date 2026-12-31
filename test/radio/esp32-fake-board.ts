/**
 * A fake ESP32 on a fake serial line, for driving the `Station` lifecycle with no board.
 *
 * A mock must start in the worst case, not the convenient one. Friendly mocks hid three
 * real bugs." So this one is hostile by construction, and every one of these is something a real
 * USB line does:
 *
 *  - **Boot text.** The board prints its ROM banner before it speaks the protocol. It arrives with
 *    no delimiter in front of it, so it fuses with whatever follows until the next 0x00 — one
 *    rejected frame, exactly as `esp32.py`'s FrameReader counts it.
 *  - **Splits that ignore frame boundaries.** Every reply is handed over in small chunks cut at a
 *    prime stride, so frames routinely arrive in pieces and two frames routinely share a chunk.
 *  - **A frame left half-delivered.** The last chunk of a burst is held back until the next burst,
 *    so the reader must carry a partial frame across reads.
 *  - **A corrupt checksum.** One frame per channel has a flipped byte; it must be counted and
 *    stepped over, not thrown.
 *  - **Out-of-order replies.** A RESULT naming a different command, and an unrelated message,
 *    arrive before the reply that is actually being waited on.
 */

import {
  CMD_CHANNEL,
  CMD_ETH_TX,
  CMD_HELLO,
  CMD_SNIFF,
  CMD_STA_JOIN,
  CMD_STATUS,
  CMD_STOP,
  FrameReader,
  MSG_CREDIT,
  MSG_INFO,
  MSG_LINK,
  MSG_RESULT,
  MSG_RX_ETH,
  MSG_RX_MGMT,
  MSG_STATUS,
  encodeFrame,
  type Frame,
} from '../../src/radio/esp32-protocol.ts';
import type { SerialPort } from '../../src/radio/esp32-link.ts';

/** The ROM banner a real ESP32 prints before the host's first command. */
const BOOT_TEXT = new TextEncoder().encode('ets Jun  8 2016 00:22:57\r\nrst:0x1 (POWERON_RESET)\r\n');

export interface FakeBoardOptions {
  /** The text INFO reports; drives the target and firmware version the link reads. */
  infoText?: string;
  /** The protocol version INFO reports. */
  protocolVersion?: number;
  /** When false, STA_JOIN is answered with LINK down. */
  joinSucceeds?: boolean;
  /** The reason byte a refused join reports. */
  joinFailureReason?: number;
  /** The address the board says it joined under. */
  stationMac?: Uint8Array;
  /** Advertisements the board reports while dwelling on a channel. */
  advertisers?: readonly Advertiser[];
  /**
   * Emit CREDIT like a real board: CREDIT 0 after HELLO, then the cumulative count as the board
   * drains its RX ring (`wire.c`). Off by default, so the lifecycle tests stay byte-for-byte what
   * they were; the flow-control tests turn it on. With it off a real board's back-pressure never
   * reaches the host — which is the hazard the flow-control code exists for.
   */
  flowControl?: boolean;
  /**
   * The RX ring, in bytes. A whole frame that arrives while this much is still undrained is DROPPED,
   * as a 16 KB ring drops what overflows it. 0 (the default) never drops. Independent of
   * `flowControl` on purpose: it is how a test shows that without flow control a burst is lost, and
   * with it nothing is.
   */
  ringBytes?: number;
  /** CREDIT every this many drained bytes (`wire.c` CREDIT_STEP). */
  creditStep?: number;
  /** How fast the board drains its ring, in bytes per 10 ms tick. */
  drainPerTick?: number;
  /**
   * Once this many bytes have drained, the board's Wi-Fi queue wedges: it stops advancing the
   * count and only repeats its last CREDIT when the line falls idle (`wire.c`). This is the
   * "board repeating one count" case — bytes the host wrote are lost on the line — that the host
   * must resync past rather than wait on forever. 0 (the default) never wedges.
   */
  creditStallAfter?: number;
}

export interface Advertiser {
  channel: number;
  rssi: number;
  source: Uint8Array;
  body: Uint8Array;
}

export class FakeBoard implements SerialPort {
  /** Every command the host sent, in order. */
  readonly commands: Frame[] = [];
  /** How many bytes the host wrote. */
  bytesWritten = 0;
  /** Frames the ring was too full to hold, in bytes — a real board's silent loss. */
  droppedBytes = 0;

  private readonly options: Required<FakeBoardOptions>;
  private readonly reader = new FrameReader();
  private readonly dataListeners = new Set<(data: Uint8Array) => void>();
  private readonly closeListeners = new Set<(error?: Error) => void>();
  private outbox: Uint8Array = new Uint8Array(0);
  private scheduled = false;
  private bootSent = false;
  private closed = false;

  // Flow control: `ringUsed` is received-but-undrained, `consumed` is the cumulative drained count
  // CREDIT reports, `lastCredit` the last count sent.
  private ringUsed = 0;
  private consumed = 0;
  private lastCredit = 0;
  private wedged = false;
  private idleTicks = 0;
  private drainTimer: ReturnType<typeof setInterval> | undefined;

  constructor(options: FakeBoardOptions = {}) {
    this.options = {
      infoText: options.infoText ?? 'pokeldn-radio esp32c3 version=1.9.3 idf=v5.3',
      protocolVersion: options.protocolVersion ?? 1,
      joinSucceeds: options.joinSucceeds ?? true,
      joinFailureReason: options.joinFailureReason ?? 0xc9,
      stationMac: options.stationMac ?? Uint8Array.from([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
      advertisers: options.advertisers ?? [],
      flowControl: options.flowControl ?? false,
      ringBytes: options.ringBytes ?? 0,
      creditStep: options.creditStep ?? 1024,
      drainPerTick: options.drainPerTick ?? 4096,
      creditStallAfter: options.creditStallAfter ?? 0,
    };
  }

  // --- the SerialPort side -------------------------------------------------------------

  async write(data: Uint8Array): Promise<void> {
    if (this.closed) throw new Error('the fake board is closed');
    this.bytesWritten += data.length;
    // One frame per write (the host writes one framed command at a time). A ring with no room for
    // it drops the whole frame, as the hardware ring drops what overflows — the reader never sees
    // those bytes, so the frame simply never arrives.
    if (this.options.ringBytes > 0 && this.ringUsed + data.length > this.options.ringBytes) {
      this.droppedBytes += data.length;
      return;
    }
    this.ringUsed += data.length;
    if (this.options.flowControl) this.startDraining();
    for (const frame of this.reader.feed(data)) {
      this.commands.push(frame);
      this.answer(frame);
    }
  }

  /** Drains the ring over time and credits what it has drained, the way the firmware does. */
  private startDraining(): void {
    if (this.drainTimer || this.closed) return;
    this.drainTimer = setInterval(() => {
      if (this.closed) return;
      if (this.wedged) {
        // The Wi-Fi queue is stuck: the count never advances, and only the firmware's idle-credit
        // repeat goes out (every ~50 ms), so the host sees a board that is alive but not draining.
        if (++this.idleTicks % 5 === 0) this.emitCreditValue(this.consumed);
        return;
      }
      const take = Math.min(this.ringUsed, this.options.drainPerTick);
      this.ringUsed -= take;
      this.consumed += take;
      if (this.options.creditStallAfter > 0 && this.consumed >= this.options.creditStallAfter) {
        this.wedged = true;
        this.emitCreditValue(this.consumed);
        return;
      }
      if (this.consumed - this.lastCredit >= this.options.creditStep || (take > 0 && this.ringUsed === 0)) {
        this.sendCredit();
      }
    }, 10);
    this.drainTimer.unref?.();
  }

  private sendCredit(): void {
    this.lastCredit = this.consumed;
    this.emitCreditValue(this.consumed);
  }

  private emitCreditValue(value: number): void {
    const payload = new Uint8Array(4);
    new DataView(payload.buffer).setUint32(0, value >>> 0, true);
    this.emit(MSG_CREDIT, payload);
  }

  onData(listener: (data: Uint8Array) => void): () => void {
    this.dataListeners.add(listener);
    return () => this.dataListeners.delete(listener);
  }

  onClose(listener: (error?: Error) => void): () => void {
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.drainTimer) clearInterval(this.drainTimer);
  }

  /** Simulates the board being unplugged. */
  unplug(error?: Error): void {
    this.closed = true;
    if (this.drainTimer) clearInterval(this.drainTimer);
    for (const listener of [...this.closeListeners]) listener(error);
  }

  // --- the board's own voice -----------------------------------------------------------

  /** Pushes one message to the host, in awkward chunks, as if the board had sent it. */
  emit(type: number, payload: Uint8Array = new Uint8Array(0)): void {
    this.enqueue(encodeFrame(type, payload));
  }

  /** Pushes bytes with no framing at all: line noise. */
  emitRaw(data: Uint8Array): void {
    this.enqueue(data);
  }

  /** A frame with one byte of its body flipped, so its checksum no longer holds. */
  emitCorrupt(type: number, payload: Uint8Array): void {
    const frame = encodeFrame(type, payload);
    const broken = Uint8Array.from(frame);
    broken[2] = (broken[2]! ^ 0xff) || 0x5a; // never 0, which would end the frame early
    this.enqueue(broken);
  }

  /** Commands of one type that reached the board. */
  commandsOf(type: number): Frame[] {
    return this.commands.filter((c) => c.type === type);
  }

  private answer(frame: Frame): void {
    switch (frame.type) {
      case CMD_HELLO: {
        if (!this.bootSent) {
          // No delimiter in front of it: the banner fuses with the INFO frame behind it and
          // costs exactly one rejected frame, which is what a real board does.
          this.enqueue(BOOT_TEXT);
          this.bootSent = true;
        }
        const text = new TextEncoder().encode(this.options.infoText);
        const payload = new Uint8Array(14 + text.length);
        payload[0] = this.options.protocolVersion;
        payload.set(Uint8Array.from([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]), 1);
        payload.set(Uint8Array.from([0x02, 0x11, 0x22, 0x33, 0x44, 0x56]), 7);
        payload[13] = 3;
        payload.set(text, 14);
        this.emit(MSG_INFO, payload);
        if (this.options.flowControl) {
          // `wire_credit_reset`: the count restarts and a CREDIT 0 shuts the host's window from the
          // first byte after the HELLO.
          this.consumed = 0;
          this.lastCredit = 0;
          this.ringUsed = 0;
          this.sendCredit();
        }
        return;
      }
      case CMD_CHANNEL: {
        // Before the reply we are waited on for: a RESULT naming a different command, and a
        // frame whose checksum is wrong. Both must be stepped over.
        this.emit(MSG_RESULT, resultPayload(CMD_STATUS, 0));
        this.emitCorrupt(MSG_STATUS, new TextEncoder().encode('mode=0 rx_eth=0'));
        this.emit(MSG_RESULT, resultPayload(CMD_CHANNEL, 0));
        for (const advertiser of this.options.advertisers) {
          if (advertiser.channel !== frame.payload[0]) continue;
          this.emit(MSG_RX_MGMT, rxMgmtPayload(advertiser.channel, advertiser.rssi, advertiser.source, advertiser.body));
        }
        return;
      }
      case CMD_STA_JOIN: {
        this.emit(MSG_RESULT, resultPayload(CMD_STA_JOIN, 0));
        this.emit(MSG_LINK, linkPayload(this.options.joinSucceeds, this.options.joinSucceeds ? 0 : this.options.joinFailureReason, this.options.stationMac));
        return;
      }
      case CMD_STOP:
        this.emit(MSG_RESULT, resultPayload(CMD_STOP, 0));
        return;
      case CMD_SNIFF:
        this.emit(MSG_RESULT, resultPayload(CMD_SNIFF, 0));
        return;
      case CMD_STATUS:
        this.emit(MSG_STATUS, new TextEncoder().encode('mode=3 tx_eth=7 tx_acked=7 tx_unacked=0'));
        return;
      case CMD_ETH_TX:
        return; // no reply, as the firmware sends none
      default:
        this.emit(MSG_RESULT, resultPayload(frame.type, -0x102)); // ESP_ERR_NOT_SUPPORTED
    }
  }

  private enqueue(data: Uint8Array): void {
    this.outbox = concat(this.outbox, data);
    if (this.scheduled || this.closed) return;
    this.scheduled = true;
    setImmediate(() => {
      this.scheduled = false;
      this.pump();
    });
  }

  /**
   * Hands part of the outbox to the host, in small chunks, keeping the last three bytes back for
   * the next turn of the loop — so a frame is routinely split across two reads, which is the case
   * a reader that assumes "one read, whole frames" gets wrong.
   */
  private pump(): void {
    if (this.closed || this.outbox.length === 0) return;
    const take = this.outbox.length > 4 ? this.outbox.length - 3 : this.outbox.length;
    const stream = this.outbox.subarray(0, take);
    this.outbox = this.outbox.slice(take);
    const STRIDE = 7; // prime, so chunk edges land inside frames rather than between them
    for (let i = 0; i < stream.length; i += STRIDE) {
      const chunk = stream.subarray(i, Math.min(i + STRIDE, stream.length));
      for (const listener of [...this.dataListeners]) listener(chunk);
    }
    if (this.outbox.length > 0) this.enqueue(new Uint8Array(0));
  }
}

export function resultPayload(command: number, code: number): Uint8Array {
  const out = new Uint8Array(5);
  out[0] = command;
  new DataView(out.buffer).setInt32(1, code, true);
  return out;
}

export function linkPayload(up: boolean, reason: number, mac: Uint8Array): Uint8Array {
  const out = new Uint8Array(9);
  out[0] = up ? 1 : 0;
  new DataView(out.buffer).setUint16(1, reason, true);
  out.set(mac, 3);
  return out;
}

/** RX_MGMT: channel, RSSI, then an 802.11 vendor Action frame carrying `body`. */
export function rxMgmtPayload(channel: number, rssi: number, source: Uint8Array, body: Uint8Array): Uint8Array {
  const frame = new Uint8Array(24 + body.length);
  frame[0] = 0xd0; // management, subtype 13 (Action)
  frame.set(Uint8Array.from([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), 4); // addr1
  frame.set(source, 10); // addr2
  frame.set(source, 16); // addr3
  frame.set(body, 24);
  const out = new Uint8Array(2 + frame.length);
  out[0] = channel;
  out[1] = rssi & 0xff;
  out.set(frame, 2);
  return out;
}

/** RX_ETH: a whole Ethernet frame, as the board's driver hands it up. */
export function rxEthPayload(target: Uint8Array, source: Uint8Array, etherType: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(14 + payload.length);
  out.set(target, 0);
  out.set(source, 6);
  new DataView(out.buffer).setUint16(12, etherType, false);
  out.set(payload, 14);
  return out;
}

export { MSG_RX_ETH, MSG_RX_MGMT, MSG_LINK, MSG_CREDIT };

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
