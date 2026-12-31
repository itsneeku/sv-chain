/**
 * Pia 5.29-5.43's reliable sliding window, protocol 0x7c (port of
 * pokeldn's `ldn/reliable5.py`). Version 3; Sword's version 4 parses with no
 * change. This is the channel bug 2 rides on, so it must be exact.
 */

export const PROTOCOL = 0x7c;
export const VERSION = 3;
export const PORT = 0;
export const MESSAGE_FLAGS = 0x01;

export const HEADER_SIZE = 9;
export const MAX_PAYLOAD = 0x5a0;
export const MAX_DESTINATION_BITS = 31;
export const MAX_ACK_ENTRIES = 32;
export const ACK_ENTRY_SIZE = 21;

export const FLAG_APPLICATION_DATA = 0x01;
export const FLAG_MESSAGE_START = 0x02;
export const FLAG_MESSAGE_END = 0x04;
export const FLAG_IS_INITIALIZED = 0x08;
export const FLAG_ZLIB = 0x10;
export const FLAG_RESET = 0x20;
export const FLAG_RESET_ACK = 0x40;

const FLAG_NAMES: readonly (readonly [number, string])[] = [
  [FLAG_APPLICATION_DATA, 'APPLICATION_DATA'],
  [FLAG_MESSAGE_START, 'START'],
  [FLAG_MESSAGE_END, 'END'],
  [FLAG_IS_INITIALIZED, 'INITIALIZED'],
  [FLAG_ZLIB, 'ZLIB'],
  [FLAG_RESET, 'RESET'],
  [FLAG_RESET_ACK, 'RESET_ACK'],
];

export function flagNames(flags: number): string[] {
  const out = FLAG_NAMES.filter(([bit]) => flags & bit).map(([, name]) => name);
  const known = FLAG_NAMES.reduce((sum, [bit]) => sum + bit, 0);
  const rest = flags & ~known;
  if (rest) out.push(`unknown 0x${rest.toString(16).padStart(2, '0')}`);
  return out;
}

/** 9, or 13 once there is a bitmap: the console's own arithmetic. */
export function headerSize(destinationBits: number): number {
  return HEADER_SIZE + (((destinationBits + 0x1f) >> 3) & 0x3c);
}

export interface BuildHeaderOptions {
  lowestPending?: number;
  streamId?: number;
  destinationBits?: number;
  bitmap?: readonly number[];
}

export function buildHeader(
  flags: number,
  sequenceId: number,
  payloadSize: number,
  options: BuildHeaderOptions = {},
): Uint8Array {
  const { lowestPending = 0, streamId = 0, destinationBits = 0, bitmap = [] } = options;
  if (destinationBits > MAX_DESTINATION_BITS) {
    throw new RangeError(`${destinationBits} destination bits; the console refuses 0x20 and above`);
  }
  if (payloadSize > MAX_PAYLOAD) {
    throw new RangeError(`payload ${payloadSize}; the console refuses 0x5a1 and above`);
  }
  const words = (headerSize(destinationBits) - HEADER_SIZE) / 4;
  const out = new Uint8Array(HEADER_SIZE + words * 4);
  const view = new DataView(out.buffer);
  out[0] = flags & 0xff;
  out[1] = streamId & 0xff;
  view.setUint16(2, payloadSize, false);
  view.setUint16(4, sequenceId & 0xffff, false);
  view.setUint16(6, lowestPending & 0xffff, false);
  out[8] = destinationBits & 0xff;
  for (let i = 0; i < words; i++) {
    view.setUint32(HEADER_SIZE + 4 * i, (bitmap[i] ?? 0) >>> 0, false);
  }
  return out;
}

export interface ParsedHeader {
  flags: number;
  flagNames: string[];
  streamId: number;
  payloadSize: number;
  sequenceId: number;
  lowestPending: number;
  destinationBits: number;
  bitmap: number[];
  headerSize: number;
  payload: Uint8Array;
  truncated: boolean;
  isAck: boolean;
}

export function parse(data: Uint8Array): ParsedHeader {
  if (data.length < HEADER_SIZE) {
    throw new RangeError(`a reliable message is at least ${HEADER_SIZE} bytes, got ${data.length}`);
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const size = view.getUint16(2, false);
  if (size > MAX_PAYLOAD) {
    throw new RangeError(`payload size 0x${size.toString(16)} is 0x5a1 or more, which the console refuses`);
  }
  const bits = data[8] as number;
  if (bits > MAX_DESTINATION_BITS) {
    throw new RangeError(`${bits} destination bits is 0x20 or more, which the console refuses`);
  }
  const head = headerSize(bits);
  const flags = data[0] as number;
  const bitmap: number[] = [];
  for (let i = 0; i < (head - HEADER_SIZE) / 4; i++) bitmap.push(view.getUint32(HEADER_SIZE + 4 * i, false));
  const payload = data.subarray(head, head + size);
  return {
    flags,
    flagNames: flagNames(flags),
    streamId: data[1] as number,
    payloadSize: size,
    sequenceId: view.getUint16(4, false),
    lowestPending: view.getUint16(6, false),
    destinationBits: bits,
    bitmap,
    headerSize: head,
    payload,
    truncated: payload.length < size,
    isAck: !(flags & FLAG_APPLICATION_DATA),
  };
}

export interface AckEntry {
  streamId: number;
  ackId: number;
  field0x50: number;
  mask: Uint8Array;
}

export function parseAckPayload(data: Uint8Array): { unknown0: number; count: number; entries: AckEntry[] } {
  if (data.length < 2) throw new RangeError(`an ack payload is at least two bytes, got ${data.length}`);
  const count = data[1] as number;
  if (count > MAX_ACK_ENTRIES) {
    throw new RangeError(`${count} ack entries is 0x21 or more, which the console refuses`);
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const entries: AckEntry[] = [];
  let off = 2;
  for (let i = 0; i < count; i++) {
    if (off + ACK_ENTRY_SIZE > data.length) break;
    entries.push({
      streamId: data[off] as number,
      ackId: view.getUint16(off + 1, false),
      field0x50: view.getUint16(off + 3, false),
      mask: data.subarray(off + 5, off + 21),
    });
    off += ACK_ENTRY_SIZE;
  }
  return { unknown0: data[0] as number, count, entries };
}

export const ACK_SEQUENCE = 0xffff;

/** The highest id such that every id from `start` + 1 up to it has been received. */
export function contiguousThrough(sequenceIds: Iterable<number>, start = 0): number {
  const have = new Set(sequenceIds);
  let through = start;
  while (have.has(through + 1)) through++;
  return through;
}

export interface BuildAckMessageOptions {
  streamId?: number;
  field0x50?: number;
  mask?: Uint8Array;
  lowestPending?: number;
  unknown0?: number;
}

export function buildAckMessage(ackId: number, options: BuildAckMessageOptions = {}): Uint8Array {
  const { streamId = 0, mask = new Uint8Array(0), lowestPending, unknown0 = 0 } = options;
  const field0x50 = options.field0x50 ?? Math.max(0, ackId - 1);
  const body = buildAckPayload([{ streamId, ackId, field0x50, mask }], unknown0);
  const header = buildHeader(0, ACK_SEQUENCE, body.length, {
    lowestPending: lowestPending ?? ackId,
    streamId,
  });
  return concat(header, body);
}

export interface AckPayloadEntry {
  streamId?: number;
  ackId: number;
  field0x50?: number;
  mask?: Uint8Array;
}

/** The bulk ack, 2 + 21 per entry. `unknown0` is byte 0, 0 in every captured ack. */
export function buildAckPayload(entries: readonly AckPayloadEntry[], unknown0 = 0): Uint8Array {
  if (entries.length > MAX_ACK_ENTRIES) {
    throw new RangeError(`${entries.length} ack entries; the console refuses 0x21 and above`);
  }
  const parts: Uint8Array[] = [new Uint8Array([unknown0 & 0xff, entries.length & 0xff])];
  for (const e of entries) {
    const mask = padTo(e.mask ?? new Uint8Array(0), 16);
    const entry = new Uint8Array(5);
    const view = new DataView(entry.buffer);
    entry[0] = (e.streamId ?? 0) & 0xff;
    view.setUint16(1, e.ackId & 0xffff, false);
    view.setUint16(3, (e.field0x50 ?? 0) & 0xffff, false);
    parts.push(entry, mask);
  }
  return concat(...parts);
}

/**
 * A receiver's message layer: fragments joined per stream in sequence order, and a sequence id
 * already delivered refused.
 */
export class Reassembler {
  private readonly fragments = new Map<number, Map<number, Uint8Array>>();
  private readonly delivered = new Map<number, Set<number>>();

  reset(): void {
    this.fragments.clear();
    this.delivered.clear();
  }

  take(d: ParsedHeader): ['repeat' | 'partial' | 'message', Uint8Array | null] {
    const { streamId: stream, sequenceId: seq } = d;
    let delivered = this.delivered.get(stream);
    if (!delivered) {
      delivered = new Set();
      this.delivered.set(stream, delivered);
    }
    if (delivered.has(seq)) return ['repeat', null];
    let frag = this.fragments.get(stream);
    if (!frag) {
      frag = new Map();
      this.fragments.set(stream, frag);
    }
    if (d.flags & FLAG_MESSAGE_START) frag.clear();
    frag.set(seq, d.payload);
    if (!(d.flags & FLAG_MESSAGE_END)) return ['partial', null];
    const keys = [...frag.keys()].sort((a, b) => a - b);
    const payload = concat(...keys.map((k) => frag.get(k) as Uint8Array));
    for (const k of keys) delivered.add(k);
    frag.clear();
    return ['message', payload];
  }
}

/**
 * `message` with its header's lowest-pending field replaced. The receiver walks its base up to it
 * over empty slots and then discards what arrives below, so a sender never declares more than its
 * own lowest unacknowledged sequence.
 */
export function setLowestPending(message: Uint8Array, lowest: number): Uint8Array {
  const out = Uint8Array.from(message);
  new DataView(out.buffer).setUint16(6, lowest & 0xffff, false);
  return out;
}

/** 0x74f284: offsets past 0x7f are never released by the mask. */
export const MASK_BITS = 128;

function maskBit(mask: Uint8Array, bit: number): boolean {
  return ((mask[bit >> 3] ?? 0) & (1 << (bit % 8))) !== 0;
}

/**
 * The sixteen-byte acknowledgement mask: bit `seq - ack_id - 1` for each held sequence. Four
 * little-endian words: the console copies the bytes as stored and reads a word at a time.
 */
export function buildMask(held: Iterable<number>, ackId: number): Uint8Array {
  const out = new Uint8Array(16);
  for (const seq of held) {
    const bit = seq - ackId - 1;
    if (bit >= 0 && bit < MASK_BITS) out[bit >> 3] = (out[bit >> 3] ?? 0) | (1 << (bit % 8));
  }
  return out;
}

/**
 * One peer stream as the console's own window receives it: messages handed over in sequence
 * order, a gap holding everything behind it, a sequence already taken refused.
 */
export class ReceiveWindow {
  next: number;
  readonly held = new Map<number, Uint8Array>();

  constructor(start = 1) {
    this.next = start;
  }

  /** The messages now deliverable, in order; empty for a repeat or one behind a gap. */
  take(seq: number, message: Uint8Array): Uint8Array[] {
    if (seq >= this.next && !this.held.has(seq)) this.held.set(seq, message);
    const out: Uint8Array[] = [];
    while (this.held.has(this.next)) {
      out.push(this.held.get(this.next) as Uint8Array);
      this.held.delete(this.next);
      this.next++;
    }
    return out;
  }

  mask(): Uint8Array {
    return buildMask(this.held.keys(), this.next);
  }
}

interface PendingEntry<T> {
  item: T;
  lastSent: number;
}

/**
 * A sender's data messages, each kept until the peer's acknowledgement releases it and due again
 * every `interval` seconds until then. Trap: a resend keeps its sequence id.
 */
export class SendWindow<T = unknown> {
  readonly interval: number;
  private readonly pending = new Map<string, [number, number, PendingEntry<T>]>();

  constructor(interval: number) {
    this.interval = interval;
  }

  private static key(stream: number, seq: number): string {
    return `${stream}:${seq}`;
  }

  sent(stream: number, seq: number, item: T, now: number): void {
    this.pending.set(SendWindow.key(stream, seq), [stream, seq, { item, lastSent: now }]);
  }

  /** The sequences released on `stream`. An id of 0 applies nothing. */
  acked(stream: number, ackId: number, mask: Uint8Array = new Uint8Array(0)): number[] {
    if (!ackId) return [];
    const paddedMask = padTo(mask, 16);
    const gone: number[] = [];
    for (const [s, seq] of this.pending.values()) {
      if (s !== stream) continue;
      const bit = seq - ackId - 1;
      if (seq < ackId || (bit >= 0 && bit < MASK_BITS && maskBit(paddedMask, bit))) gone.push(seq);
    }
    gone.sort((a, b) => a - b);
    for (const seq of gone) this.pending.delete(SendWindow.key(stream, seq));
    return gone;
  }

  /** The lowest sequence unacknowledged on `stream`, else `default`. */
  lowest(stream: number, defaultValue: number): number {
    let min = defaultValue;
    let found = false;
    for (const [s, seq] of this.pending.values()) {
      if (s === stream && (!found || seq < min)) {
        min = seq;
        found = true;
      }
    }
    return min;
  }

  /** `[stream, seq, item]` unacknowledged for `interval`, in order; each is due again. */
  due(now: number): [number, number, T][] {
    const entries = [...this.pending.values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const out: [number, number, T][] = [];
    for (const [stream, seq, pending] of entries) {
      if (now - pending.lastSent >= this.interval) {
        pending.lastSent = now;
        out.push([stream, seq, pending.item]);
      }
    }
    return out;
  }

  /** Drop every stream `drop(stream)` is true of: a peer that rejoined restarts at 1. */
  forget(drop: (stream: number) => boolean): void {
    for (const [key, [stream]] of this.pending) if (drop(stream)) this.pending.delete(key);
  }
}

function padTo(data: Uint8Array, length: number): Uint8Array {
  if (data.length === length) return data;
  const out = new Uint8Array(length);
  out.set(data.subarray(0, length));
  return out;
}

export function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
