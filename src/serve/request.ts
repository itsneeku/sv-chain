// Protocol-2 request framing.
import { align8, readU64LE, viewOf } from "./bytes.ts";
import {
  CALL_BYTES,
  DATA_OFFSET,
  MAX_CALLS,
  MAX_DATA_BYTES,
  OUTPUT_BYTES,
  REQUEST_HEADER_BYTES,
  REQUEST_MAGIC,
} from "./constants.ts";

// Named CallRecord, not Record, to avoid shadowing TypeScript's builtin Record<K, V>.
export interface CallRecord {
  readonly fn: number;
  readonly a0: number;
  readonly a1: number;
  readonly a2: number;
  readonly a3: number;
}

export interface Request {
  readonly count: number;
  readonly dataLen: number;
  readonly outputBytes: number;
  readonly data: Uint8Array;
  readonly records: readonly CallRecord[];
}

export interface RequestHeader {
  readonly magic: number;
  readonly count: number;
  readonly dataLen: number;
  readonly outputBytes: number;
}

/** Return (magic, count, dataLen, outputBytes) from a request's 0x20 header. */
export function parseRequestHeader(requestBytes: Uint8Array): RequestHeader {
  if (requestBytes.length < REQUEST_HEADER_BYTES) {
    throw new RangeError(`request shorter than 0x20 header: ${requestBytes.length} B`);
  }
  const view = viewOf(requestBytes);
  return {
    magic: readU64LE(view, 0),
    count: readU64LE(view, 8),
    dataLen: readU64LE(view, 16),
    outputBytes: readU64LE(view, 24),
  };
}

/**
 * Parse and strictly validate one protocol-2 request packet.
 *
 * Stop packet: 0x20 bytes, magic=0x32504352, count=dataLen=outputBytes=0.
 * Request packet: 0x20 header + data[dataLen] (padded to align8) + count
 * 40-byte records [fn, a0, a1, a2, a3]. The packet must have the exact
 * requestPacket length.
 */
export function parseRequest(requestBytes: Uint8Array): Request {
  const { magic, count, dataLen, outputBytes } = parseRequestHeader(requestBytes);
  if (magic !== REQUEST_MAGIC) {
    throw new RangeError(`bad request magic 0x${magic.toString(16)} (want 0x${REQUEST_MAGIC.toString(16)})`);
  }
  if (count === 0) {
    if (requestBytes.length !== REQUEST_HEADER_BYTES) {
      throw new RangeError(`stop packet must be exactly 0x20 bytes, got ${requestBytes.length}`);
    }
    if (dataLen !== 0 || outputBytes !== 0) {
      throw new RangeError("stop packet header must have dataLen=outputBytes=0");
    }
    return { count: 0, dataLen: 0, outputBytes: 0, data: new Uint8Array(0), records: [] };
  }
  if (count > MAX_CALLS) {
    throw new RangeError(`count ${count} exceeds MAX_CALLS ${MAX_CALLS}`);
  }
  if (dataLen > MAX_DATA_BYTES) {
    throw new RangeError(`dataLen ${dataLen} exceeds MAX_DATA_BYTES ${MAX_DATA_BYTES}`);
  }
  if (outputBytes > OUTPUT_BYTES) {
    throw new RangeError(`outputBytes ${outputBytes} exceeds OUTPUT_BYTES ${OUTPUT_BYTES}`);
  }
  const callsAt = REQUEST_HEADER_BYTES + align8(dataLen);
  const expected = callsAt + count * CALL_BYTES;
  if (requestBytes.length !== expected) {
    throw new RangeError(
      `request length ${requestBytes.length} != expected ${expected} ` +
        `(header 0x20 + align8(${dataLen}) + ${count}*40)`,
    );
  }
  const data = requestBytes.slice(DATA_OFFSET, DATA_OFFSET + dataLen);
  const view = viewOf(requestBytes);
  const records: CallRecord[] = [];
  for (let index = 0; index < count; index++) {
    const off = callsAt + index * CALL_BYTES;
    records.push({
      fn: readU64LE(view, off),
      a0: readU64LE(view, off + 8),
      a1: readU64LE(view, off + 16),
      a2: readU64LE(view, off + 24),
      a3: readU64LE(view, off + 32),
    });
  }
  return { count, dataLen, outputBytes, data, records };
}

/**
 * Exact protocol-2 response length: align8(outputBytes) + count*8.
 * count == 0 is the stop packet and expects no reply -> returns 0.
 */
export function expectedResponseLen(count: number, outputBytes: number): number {
  if (!Number.isInteger(count)) {
    throw new TypeError(`count must be an int, got ${count}`);
  }
  if (!Number.isInteger(outputBytes)) {
    throw new TypeError(`outputBytes must be an int, got ${outputBytes}`);
  }
  if (count === 0) return 0;
  if (!(count >= 1 && count <= MAX_CALLS)) {
    throw new RangeError(`count must be 1..${MAX_CALLS}, got ${count}`);
  }
  if (!(outputBytes >= 0 && outputBytes <= OUTPUT_BYTES)) {
    throw new RangeError(`outputBytes must be 0..${OUTPUT_BYTES}, got ${outputBytes}`);
  }
  return align8(outputBytes) + count * 8;
}
