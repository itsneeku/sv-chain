/**
 * The reliable streams a Scarlet / Violet station runs (0x80 ports 0-2, 0x81 ports 0-7) and the
 * zlib records they carry; a station sends records on the 0x81 port of its own index (port of
 * pokeldn's `sv/streams.py`).
 *
 * `parse_send_spec`, the Python launcher's `--send-on-open` CLI-argument parser, is not ported:
 * it is a command-line convenience, not wire protocol.
 */

import { constants as zlibConstants, createDeflate, createInflate } from 'node:zlib';
import * as reliable from './reliable.ts';
import { concat } from './reliable.ts';

/** Both retail stations' flags. At this band 0x01 skips the station lookup and sets no wake bit. */
export const MESSAGE_FLAGS_RTT = 0x00;
export const MESSAGE_FLAGS_DATA = 0x00;
export const MESSAGE_FLAGS_ACK = 0xa0;

export const PROTOCOL_BROADCAST = 0x80;
export const PROTOCOL_STREAM = 0x81;
export const BROADCAST_PORTS = [0, 1, 2] as const;
export const STREAM_PORTS = [0, 1, 2, 3, 4, 5, 6, 7] as const;
export const ACK_ENTRIES = 4;
export const HOST_INDEX = 0;
export const JOINER_INDEX = 1;
/** The second open payload states its port in its first two bytes; the first does not. */
export const OPEN_PORTS: Record<number, readonly [number, number]> = { [HOST_INDEX]: [1, 5], [JOINER_INDEX]: [0, 4] };
export const OPEN_PAYLOAD_LOW = hexToBytes('0000000000f38800000000');
export const ZLIB_HEADER = hexToBytes('484b');

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  return out;
}

/** The eleven bytes the INITIALIZED open on this port carries. */
export function openPayload(port: number): Uint8Array {
  if (port < 4) return OPEN_PAYLOAD_LOW;
  return concat(new Uint8Array([0, port]), hexToBytes('00000ff00800000000'));
}

/** `[protocol, port]` for all eleven streams, in the order a station sends them. */
export function everyStream(): [number, number][] {
  return [
    ...BROADCAST_PORTS.map((p): [number, number] => [PROTOCOL_BROADCAST, p]),
    ...STREAM_PORTS.map((p): [number, number] => [PROTOCOL_STREAM, p]),
  ];
}

/** The destination bitmap a station writes: the bit of the station it is talking to. */
export function bitmapFor(stationIndex: number): number {
  return 1 << (1 - stationIndex);
}

/**
 * What a retail station acknowledges of one peer's stream: ids below the peer's lowest pending
 * count as held.
 */
export function ackPosition(received: Iterable<number>, peerLowestPending = 1): [number, Uint8Array] {
  const have = new Set(received);
  for (let i = 1; i < peerLowestPending; i++) have.add(i);
  const through = reliable.contiguousThrough(have);
  const mask = new Uint8Array(16);
  for (const seq of have) {
    const bit = seq - through - 2;
    if (bit >= 0 && bit < 128) mask[bit >> 3] = (mask[bit >> 3] ?? 0) | (1 << (bit % 8));
  }
  return [through, mask];
}

export interface BuildAckOptions {
  unknown0?: number;
  streamId?: number;
  entryCount?: number;
  destinationBits?: number;
  masks?: ReadonlyMap<number, Uint8Array>;
  to?: number;
}

/**
 * The bulk ack in the retail shape: entry k acknowledges station k with one past `highest[k]`.
 */
export function buildAck(highest: ReadonlyMap<number, number>, ourNextSeq: number, stationIndex: number, options: BuildAckOptions = {}): Uint8Array {
  const {
    unknown0 = 0,
    streamId = 0,
    entryCount = ACK_ENTRIES,
    destinationBits = 3,
    masks = new Map<number, Uint8Array>(),
    to,
  } = options;
  const entries: reliable.AckPayloadEntry[] = [];
  for (let k = 0; k < entryCount; k++) {
    const h = highest.get(k) ?? 0;
    entries.push({ streamId: 0, ackId: h + 1, field0x50: h + 1, mask: masks.get(k) ?? new Uint8Array(0) });
  }
  const payload = reliable.buildAckPayload(entries, unknown0);
  const bitmap = destinationBits ? [to === undefined ? bitmapFor(stationIndex) : 1 << to] : [];
  const header = reliable.buildHeader(0, reliable.ACK_SEQUENCE, payload.length, {
    lowestPending: ourNextSeq,
    streamId,
    destinationBits,
    bitmap,
  });
  return concat(header, payload);
}

/** The INITIALIZED data message that opens one of a station's two streams. */
export function buildOpen(port: number, stationIndex: number, sequenceId = 1): Uint8Array {
  const payload = openPayload(port);
  const flags = reliable.FLAG_APPLICATION_DATA | reliable.FLAG_MESSAGE_START | reliable.FLAG_MESSAGE_END | reliable.FLAG_IS_INITIALIZED;
  const header = reliable.buildHeader(flags, sequenceId, payload.length, {
    lowestPending: 1,
    streamId: 0,
    destinationBits: 3,
    bitmap: [bitmapFor(stationIndex)],
  });
  return concat(header, payload);
}

export interface BuildRecordMessageOptions {
  lowestPending?: number;
  streamId?: number;
  initialized?: boolean;
}

/**
 * A compressed record as one reliable message (START, END, ZLIB); a station's first record on a
 * stream carries INITIALIZED too, flags 0x1F then 0x17.
 */
export function buildRecordMessage(
  record: Uint8Array,
  sequenceId: number,
  stationIndex: number,
  options: BuildRecordMessageOptions = {},
): Uint8Array {
  const { lowestPending = 1, streamId = 0, initialized = false } = options;
  const flags =
    reliable.FLAG_APPLICATION_DATA |
    reliable.FLAG_MESSAGE_START |
    reliable.FLAG_MESSAGE_END |
    reliable.FLAG_ZLIB |
    (initialized ? reliable.FLAG_IS_INITIALIZED : 0);
  const header = reliable.buildHeader(flags, sequenceId, record.length, {
    lowestPending,
    streamId,
    destinationBits: 3,
    bitmap: [bitmapFor(stationIndex)],
  });
  return concat(header, record);
}

/**
 * The record as the game frames one: zlib, 4 KB window, sync-flushed then finished. Asynchronous:
 * Node exposes a mid-stream sync flush only through the streaming `Deflate` class, not the
 * one-shot `deflateSync` helper.
 */
export function compress(record: Uint8Array, level = 5, windowBits = 12): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const deflate = createDeflate({ level, windowBits });
    const chunks: Uint8Array[] = [];
    deflate.on('data', (chunk: Uint8Array) => chunks.push(chunk));
    deflate.on('error', reject);
    deflate.on('end', () => resolve(concat(...chunks)));
    deflate.write(record, (err) => {
      if (err) {
        reject(err);
        return;
      }
      deflate.flush(zlibConstants.Z_SYNC_FLUSH, () => deflate.end());
    });
  });
}

/** The record behind a ZLIB-flagged message's payload. */
export function decompress(payload: Uint8Array): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const inflate = createInflate();
    const chunks: Uint8Array[] = [];
    inflate.on('data', (chunk: Uint8Array) => chunks.push(chunk));
    inflate.on('error', reject);
    inflate.on('end', () => resolve(concat(...chunks)));
    inflate.end(payload);
  });
}

/** An 11-byte RTT request: kind 0, eight bytes of clock, target 0. */
export function buildRttRequest(timestamp8: Uint8Array): Uint8Array {
  const clock = new Uint8Array(8);
  clock.set(timestamp8.subarray(0, 8), 8 - Math.min(8, timestamp8.length));
  return concat(new Uint8Array([0]), clock, new Uint8Array([0, 0]));
}

/** The answer a retail station sends: kind 1, the requester's clock, target its variable id. */
export function buildRttResponse(payload: Uint8Array, peerVar: number): Uint8Array {
  const out = new Uint8Array(11);
  out[0] = 1;
  out.set(payload.subarray(1, 9), 1);
  new DataView(out.buffer).setUint16(9, peerVar & 0xffff, false);
  return out;
}
