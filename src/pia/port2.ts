/**
 * Port 2 of the game's reliable protocols: the type-7 announcement a host relays, the type-3 join
 * and the type-9 answer (dispatcher `0x1954aec`). Tagged encoding as `./channelTable.ts`, plus
 * `0xbc` for a byte string (port of pokeldn's `sv/port2.py`).
 *
 * Bug 1 leaks through exactly these records: a type-6
 * session message carries an unclamped member count the handler trusts past the parser's fixed
 * four-element arrays.
 */

import { deflateSync } from 'node:zlib';
import { TUPLE as TUPLE_TAG, decodeUint, encodeUint } from './channelTable.ts';
import { concat } from './reliable.ts';

export const TUPLE = TUPLE_TAG;
export const BYTES = 0xbc;
export const LIST = 0xba;
export const TYPE_JOIN = 3;
export const TYPE_SESSION = 6;
export const TYPE_ANNOUNCE = 7;
export const TYPE_ACCEPT = 9;

export const JOIN_BLOB_SIZE = 9;
export const ANNOUNCE_BLOB_SIZE = 128;

/** The u64 the game calls a station: the eight constant-id bytes read big-endian. */
export function stationId(constantId: Uint8Array): bigint {
  if (constantId.length !== 8) throw new RangeError(`a constant id is 8 bytes, not ${constantId.length}`);
  return new DataView(constantId.buffer, constantId.byteOffset, 8).getBigUint64(0, false);
}

export function encodeBytes(data: Uint8Array): Uint8Array {
  return concat(new Uint8Array([BYTES]), encodeUint(data.length), data);
}

/** The station id always goes out at full width, tag 0x83, whatever its value. */
export function encodeU64(value: bigint): Uint8Array {
  const out = new Uint8Array(9);
  out[0] = 0x83;
  new DataView(out.buffer).setBigUint64(1, value, true);
  return out;
}

/**
 * The inflated type-7 body a pair's host broadcasts first, 167 bytes. `key` is the relay's count
 * of type 1s relayed since its queues were reset; a join must name it.
 */
export function buildAnnounce(hostStationId: bigint, kind = 1, capacity = 2, zero = 0, key = 0): Uint8Array {
  const inner = concat(
    encodeUint(kind),
    encodeUint(capacity),
    encodeUint(zero),
    encodeBytes(new Uint8Array(JOIN_BLOB_SIZE)),
    encodeBytes(new Uint8Array(ANNOUNCE_BLOB_SIZE)),
    encodeUint(0),
  );
  const outer = concat(
    new Uint8Array([TUPLE]),
    encodeUint(6),
    inner,
    encodeUint(key),
    encodeUint(0),
    new Uint8Array([TUPLE]),
    encodeUint(1),
    encodeU64(hostStationId),
    encodeUint(0),
  );
  return concat(new Uint8Array([TYPE_ANNOUNCE, TUPLE]), encodeUint(1), new Uint8Array([TUPLE]), encodeUint(5), outer);
}

export interface SessionMember {
  station: bigint;
  code: number;
}

/**
 * The type 6 a raid host sends on 0x7C port 2 after the seat: the type 7's session block under
 * kind 5, then the members in join order, ours first, their codes and their count.
 */
export function buildSession(
  hostStationId: bigint,
  kind = 5,
  capacity = 4,
  members: readonly SessionMember[] = [],
): Uint8Array {
  const seated: SessionMember[] = [{ station: hostStationId, code: 0 }, ...members];
  const session = concat(
    new Uint8Array([TUPLE]),
    encodeUint(6),
    encodeUint(kind),
    encodeUint(capacity),
    encodeUint(0),
    encodeBytes(new Uint8Array(JOIN_BLOB_SIZE)),
    encodeBytes(new Uint8Array(ANNOUNCE_BLOB_SIZE)),
    encodeUint(0),
  );
  const block = concat(
    new Uint8Array([TUPLE]),
    encodeUint(5),
    session,
    encodeUint(0),
    encodeUint(0),
    new Uint8Array([TUPLE]),
    encodeUint(1),
    encodeU64(hostStationId),
    encodeUint(0),
  );
  const slotParts: Uint8Array[] = [new Uint8Array([LIST]), encodeUint(capacity)];
  for (const { station } of seated) {
    slotParts.push(new Uint8Array([TUPLE]), encodeUint(1), encodeU64(station));
  }
  for (let i = 0; i < capacity - seated.length; i++) {
    slotParts.push(new Uint8Array([TUPLE]), encodeUint(1), encodeUint(0));
  }
  const codes = new Uint8Array(capacity);
  seated.forEach((m, i) => {
    codes[i] = m.code;
  });
  return concat(
    new Uint8Array([TYPE_SESSION, TUPLE]),
    encodeUint(5),
    block,
    concat(...slotParts),
    encodeBytes(codes),
    encodeUint(seated.length),
    encodeUint(0),
  );
}

function skipField(data: Uint8Array, pos: number): number {
  if (data[pos] === BYTES) {
    const [size, next] = decodeUint(data, pos + 1);
    return next + Number(size);
  }
  return decodeUint(data, pos)[1];
}

/**
 * The key of an inflated type 7, the first integer after its six-tuple, or None. The type-3
 * handler refuses a join whose first field differs, with code 1.
 */
export function announceKey(body: Uint8Array): number | bigint | null {
  try {
    if (body[0] !== TYPE_ANNOUNCE) return null;
    let pos = 1;
    for (const count of [1, 5, 6]) {
      if (byteAt(body, pos) !== TUPLE) return null;
      const [n, next] = decodeUint(body, pos + 1);
      if (n !== count) return null;
      pos = next;
    }
    for (let i = 0; i < 6; i++) pos = skipField(body, pos);
    return decodeUint(body, pos)[0];
  } catch {
    return null;
  }
}

function byteAt(data: Uint8Array, pos: number): number {
  const v = data[pos];
  if (v === undefined) throw new RangeError('index out of range');
  return v;
}

/** The type-3 join answering an announcement under `key`. */
export function buildJoin(key = 0): Uint8Array {
  return concat(
    new Uint8Array([TYPE_JOIN, TUPLE]),
    encodeUint(2),
    encodeUint(key),
    encodeBytes(new Uint8Array(JOIN_BLOB_SIZE)),
  );
}

/** The body as the wire carries it: zlib, 4 KB window, the same as the records. */
export function deflateAnnounce(body: Uint8Array): Uint8Array {
  return new Uint8Array(deflateSync(body, { windowBits: 12, level: 6 }));
}

/** The slot byte of a type-3 join, or null when `data` is not one. */
export function parseJoin(data: Uint8Array): number | bigint | null {
  if (data.length < 6 || data[0] !== TYPE_JOIN || data[1] !== TUPLE) return null;
  const [count, afterCount] = decodeUint(data, 2);
  if (count !== 2) return null;
  const [slot, afterSlot] = decodeUint(data, afterCount);
  let pos = afterSlot;
  if (pos >= data.length || data[pos] !== BYTES) return null;
  const [size, afterSize] = decodeUint(data, pos + 1);
  if (size !== JOIN_BLOB_SIZE || data.length !== afterSize + Number(size)) return null;
  return slot;
}

/** The type-9 answer, 16 bytes: the slot the join named, the result, the joiner's id. */
export function buildAccept(joinerStationId: bigint, slot = 0, code = 0): Uint8Array {
  return concat(
    new Uint8Array([TYPE_ACCEPT, TUPLE]),
    encodeUint(3),
    encodeUint(slot),
    encodeUint(code),
    new Uint8Array([TUPLE]),
    encodeUint(1),
    encodeU64(joinerStationId),
  );
}
