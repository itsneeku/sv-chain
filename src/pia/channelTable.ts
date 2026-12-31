/**
 * Port 1 of the game's reliable channel: the channel table, each station's announcement of the
 * handler keys it has open. Encoding: the game's tagged serialisation (port of pokeldn's
 * `ldn/channel_table.py`).
 */

import { concat } from './reliable.ts';

export const TUPLE = 0xb9;
export const KEY_SIZE = 8;
export const STATE_OPEN = 1;
export const STATE_CLOSED = 0;

export function encodeUint(value: number | bigint): Uint8Array {
  const v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) throw new RangeError('unsigned only');
  if (v < 0x80n) return new Uint8Array([Number(v)]);
  if (v < 0x100n) return new Uint8Array([0x80, Number(v)]);
  if (v < 0x10000n) {
    const out = new Uint8Array(3);
    out[0] = 0x81;
    new DataView(out.buffer).setUint16(1, Number(v), true);
    return out;
  }
  if (v < 0x100000000n) {
    const out = new Uint8Array(5);
    out[0] = 0x82;
    new DataView(out.buffer).setUint32(1, Number(v), true);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = 0x83;
  new DataView(out.buffer).setBigUint64(1, v, true);
  return out;
}

/** `[value, next pos]` of the unsigned integer at `pos`. */
export function decodeUint(data: Uint8Array, pos: number): [number | bigint, number] {
  const tag = data[pos] as number;
  if (tag < 0x80) return [tag, pos + 1];
  const width = { 0x80: 1, 0x81: 2, 0x82: 4, 0x83: 8 }[tag];
  if (width === undefined) throw new RangeError(`tag 0x${tag.toString(16)} at ${pos} is not an unsigned integer`);
  const end = pos + 1 + width;
  if (end > data.length) throw new RangeError('integer runs past the end');
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (width === 1) return [view.getUint8(pos + 1), end];
  if (width === 2) return [view.getUint16(pos + 1, true), end];
  if (width === 4) return [view.getUint32(pos + 1, true), end];
  return [view.getBigUint64(pos + 1, true), end];
}

function tuple(data: Uint8Array, pos: number, fields: number): number {
  if (pos >= data.length || data[pos] !== TUPLE) throw new RangeError(`expected a tuple at ${pos}`);
  const [count, next] = decodeUint(data, pos + 1);
  if (count !== fields) throw new RangeError(`a tuple of ${count} fields at ${next}, expected ${fields}`);
  return next;
}

export interface TableEntry {
  key: Uint8Array;
  opened: boolean;
}

/** The port-1 message announcing `entries`. */
export function build(entries: readonly TableEntry[]): Uint8Array {
  const parts: Uint8Array[] = [new Uint8Array([TUPLE]), encodeUint(1), encodeUint(entries.length)];
  for (const { key, opened } of entries) {
    if (key.length !== KEY_SIZE) throw new RangeError(`a handler key is ${KEY_SIZE} bytes, not ${key.length}`);
    const view = new DataView(key.buffer, key.byteOffset, key.byteLength);
    const lo = view.getUint32(0, true);
    const hi = view.getUint32(4, true);
    parts.push(
      new Uint8Array([TUPLE]),
      encodeUint(2),
      new Uint8Array([TUPLE]),
      encodeUint(2),
      encodeUint(lo),
      encodeUint(hi),
      encodeUint(opened ? STATE_OPEN : STATE_CLOSED),
    );
  }
  return concat(...parts);
}

/** `[key, opened]` of a port-1 message. Throws on anything else. */
export function parse(payload: Uint8Array): TableEntry[] {
  let pos = tuple(payload, 0, 1);
  const [count, afterCount] = decodeUint(payload, pos);
  pos = afterCount;
  const entries: TableEntry[] = [];
  for (let i = 0; i < Number(count); i++) {
    pos = tuple(payload, pos, 2);
    pos = tuple(payload, pos, 2);
    const [lo, afterLo] = decodeUint(payload, pos);
    const [hi, afterHi] = decodeUint(payload, afterLo);
    const [state, afterState] = decodeUint(payload, afterHi);
    pos = afterState;
    if (state !== STATE_OPEN && state !== STATE_CLOSED) throw new RangeError(`key state ${state}`);
    const key = new Uint8Array(8);
    new DataView(key.buffer).setUint32(0, Number(lo), true);
    new DataView(key.buffer).setUint32(4, Number(hi), true);
    entries.push({ key, opened: state === STATE_OPEN });
  }
  if (pos !== payload.length) throw new RangeError(`${payload.length - pos} bytes after the last entry`);
  return entries;
}

/** Whether `payload` parses as a channel-table message. */
export function isAnnouncement(payload: Uint8Array): boolean {
  try {
    parse(payload);
    return true;
  } catch {
    return false;
  }
}
