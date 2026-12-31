// Byte-level helpers shared by the whole package. Uint8Array + DataView only.
// A chain "word" is a
// little-endian u64: almost all of them (addresses, record args) fit a JS
// safe integer and stay plain `number`s; the handful that pack two 32-bit
// halves with an arbitrary top bit (fragment-envelope magic/nonce, ack tags)
// do not, and are built as `bigint` at the one call site that needs them —
// never inside the per-record loops.

export type Word = number | bigint;

const TWO_POW_32 = 0x1_0000_0000;

export function align8(value: number): number {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`align8 needs a non-negative int, got ${value}`);
  }
  return (value + 7) & ~7;
}

export function checkAddr(name: string, value: number, align = 1): number {
  if (!Number.isInteger(value)) {
    throw new TypeError(`${name} must be an int, got ${value}`);
  }
  if (value <= 0) {
    throw new RangeError(`${name} must be positive, got ${value}`);
  }
  if (align > 1 && value % align !== 0) {
    throw new RangeError(`${name} must be ${align}-aligned, got 0x${value.toString(16)}`);
  }
  if (!Number.isSafeInteger(value)) {
    throw new RangeError(`${name} does not fit safely: ${value}`);
  }
  return value;
}

export function checkU32(name: string, value: number): number {
  if (!Number.isInteger(value)) {
    throw new TypeError(`${name} must be an int, got ${value}`);
  }
  if (value < 0 || value > 0xffffffff) {
    throw new RangeError(`${name} must fit in u32, got ${value}`);
  }
  return value;
}

export function checkU64(name: string, value: number): number {
  if (!Number.isInteger(value)) {
    throw new TypeError(`${name} must be an int, got ${value}`);
  }
  if (value < 0 || !Number.isSafeInteger(value)) {
    throw new RangeError(`${name} must fit in u64 (safe range), got ${value}`);
  }
  return value;
}

export function checkLenRange(name: string, value: number, lo: number, hi: number): number {
  if (!Number.isInteger(value)) {
    throw new TypeError(`${name} must be an int, got ${value}`);
  }
  if (value < lo || value > hi) {
    throw new RangeError(`${name} must be ${lo}..${hi}, got ${value}`);
  }
  return value;
}

export function viewOf(data: Uint8Array): DataView {
  return new DataView(data.buffer, data.byteOffset, data.byteLength);
}

export function readU32LE(view: DataView, offset: number): number {
  return view.getUint32(offset, true);
}

export function writeU32LE(view: DataView, offset: number, value: number): void {
  view.setUint32(offset, value >>> 0, true);
}

// Reads a little-endian u64 as a plain number. Every header/record field in
// this protocol (counts, lengths, addresses) stays well under 2**53, so this
// never loses precision in practice; it throws rather than silently truncate
// if that assumption is ever violated.
export function readU64LE(view: DataView, offset: number): number {
  const lo = view.getUint32(offset, true);
  const hi = view.getUint32(offset + 4, true);
  const value = hi * TWO_POW_32 + lo;
  if (!Number.isSafeInteger(value)) {
    throw new RangeError(`u64 at byte offset ${offset} exceeds safe-integer range`);
  }
  return value;
}

export function readU64LEBig(view: DataView, offset: number): bigint {
  return view.getBigUint64(offset, true);
}

// Writes one 64-bit chain word. A plain `number` is split into two 32-bit
// halves with ordinary arithmetic (no BigInt); a `bigint` (the fragment
// envelope's magic|nonce / total|index / ack-tag words) is written directly.
export function writeU64LE(view: DataView, offset: number, value: Word): void {
  if (typeof value === "bigint") {
    view.setBigUint64(offset, value & 0xffff_ffff_ffff_ffffn, true);
    return;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`word out of range: ${value}`);
  }
  const lo = value % TWO_POW_32;
  const hi = Math.floor(value / TWO_POW_32);
  view.setUint32(offset, lo, true);
  view.setUint32(offset + 4, hi, true);
}

export function packWordsLE(words: readonly Word[]): Uint8Array {
  const buf = new Uint8Array(words.length * 8);
  const view = viewOf(buf);
  for (let i = 0; i < words.length; i++) {
    writeU64LE(view, i * 8, words[i]!);
  }
  return buf;
}

export function unpackWordsLE(data: Uint8Array): number[] {
  if (data.length % 8 !== 0) {
    throw new RangeError(`byte length ${data.length} is not a multiple of 8`);
  }
  const view = viewOf(data);
  const words: number[] = [];
  for (let i = 0; i < data.length; i += 8) {
    words.push(readU64LE(view, i));
  }
  return words;
}

/** A mid-build word-count invariant (mirrors the Python builders' internal
 * `assert len(words) == N`), as a function call so TS does not narrow a
 * literal-typed constant's value across the `words.push(...)` calls that
 * follow it. */
export function assertWordCount(actual: number, expected: number, what: string): void {
  if (actual !== expected) {
    throw new Error(`internal: ${what} must be ${expected} words, got ${actual}`);
  }
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function zeros(length: number): Uint8Array {
  return new Uint8Array(length);
}

export function padTo(data: Uint8Array, length: number): Uint8Array {
  if (data.length > length) {
    throw new RangeError(`data is ${data.length} B, longer than pad target ${length} B`);
  }
  const out = new Uint8Array(length);
  out.set(data, 0);
  return out;
}

export function bytesToHex(data: Uint8Array): string {
  return Array.from(data, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new RangeError(`hex string has odd length: ${hex.length}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
