// Semantic oracle + arena memory model.
import { align8, checkAddr, concatBytes, viewOf, writeU32LE, writeU64LE } from "./bytes.ts";
import {
  ARENA_SIZE,
  A_REGION_BYTES,
  CALL_BYTES,
  MAX_CALLS,
  MAX_DATA_BYTES,
  OUTPUT_BYTES,
  OUTPUT_OFFSET,
  QUERY_ARENA_SIZE_LIVE,
  REQUEST_HEADER_BYTES,
  REQUEST_MAGIC,
  REQUEST_OFFSET,
  RESIDENT_DONE_VALUE,
  RESUME_CTX_BYTES,
  RESUME_CTX_OFF,
} from "./constants.ts";
import { SDK_TEXT_SIZE } from "../violet/index.ts";
import { MAIN_G_RET, SDK_CRC32_VA, SDK_LONGJMP_BODY_VA, SDK_MEMCPY_VA, SDK_MEMMOVE_VA, SDK_QUERY_MEMORY_VA } from "../violet/index.ts";
import { expectedResponseLen, parseRequest, parseRequestHeader, type Request } from "./request.ts";
import { crc32 } from "./crc32.ts";

export interface MemoryRegion {
  readonly address: number;
  readonly size: number;
  readonly type: number;
  readonly attributes: number;
  readonly permissions: number;
  readonly ipcReferences: number;
  readonly deviceReferences: number;
}

interface Segment {
  base: number;
  buf: Uint8Array;
}

export interface ArenaMemoryOptions {
  readonly P?: number;
  readonly sdkBase?: number;
  readonly mainBase?: number;
  readonly arenaSize?: number;
}

/**
 * Sparse byte-addressable memory model with QueryMemory regions.
 * `read(address, length)` returns zero bytes for unwritten spans;
 * `write(address, data)` stores arbitrary byte ranges.
 */
export class ArenaMemory {
  readonly P: number | null;
  readonly sdkBase: number | null;
  readonly mainBase: number | null;
  readonly arenaSize: number;
  readonly regions: MemoryRegion[] = [];
  private segments: Segment[] = [];

  constructor(options: ArenaMemoryOptions = {}) {
    this.P = options.P ?? null;
    this.sdkBase = options.sdkBase ?? null;
    this.mainBase = options.mainBase ?? null;
    this.arenaSize = options.arenaSize ?? ARENA_SIZE;
    if (this.P !== null) this.addRegion(this.P, QUERY_ARENA_SIZE_LIVE, 5, 0, 3, 0, 0);
    if (this.sdkBase !== null) this.addRegion(this.sdkBase, SDK_TEXT_SIZE, 3, 0, 5, 0, 0);
    // main is code: type=3 (CodeStatic), perms=5 (R-X), confirmed live by the
    // rung-1 pre-check QueryMemory(main+0x2011b0).
    if (this.mainBase !== null) this.addRegion(this.mainBase, 0x4700000, 3, 0, 5, 0, 0);
  }

  addRegion(address: number, size: number, type = 5, attributes = 0, permissions = 3, ipcReferences = 0, deviceReferences = 0): void {
    this.regions.push({ address, size, type, attributes, permissions, ipcReferences, deviceReferences });
  }

  queryMemory(address: number): MemoryRegion {
    for (const region of this.regions) {
      if (region.address <= address && address < region.address + region.size) return region;
    }
    throw new RangeError(`QueryMemory: unmapped address 0x${address.toString(16)}`);
  }

  read(address: number, length: number): Uint8Array {
    if (length < 0) throw new RangeError(`negative read length ${length}`);
    if (length === 0) return new Uint8Array(0);
    const out = new Uint8Array(length);
    const end = address + length;
    for (const { base, buf } of this.segments) {
      const segEnd = base + buf.length;
      const lo = Math.max(address, base);
      const hi = Math.min(end, segEnd);
      if (lo < hi) out.set(buf.subarray(lo - base, hi - base), lo - address);
    }
    return out;
  }

  write(address: number, data: Uint8Array): void {
    if (data.length === 0) return;
    const end = address + data.length;
    // A write that lands wholly inside one segment — every store a ROP frame
    // makes into memory it has already been uploaded to — is the same bytes
    // either way, but splitting and re-merging the segment list copies the
    // whole segment each time, which an interpreted frame does millions of
    // times.
    for (const segment of this.segments) {
      if (address >= segment.base && end <= segment.base + segment.buf.length) {
        segment.buf.set(data, address - segment.base);
        return;
      }
    }
    const newSegments: Segment[] = [];
    for (const { base, buf } of this.segments) {
      const segEnd = base + buf.length;
      if (segEnd <= address || base >= end) {
        newSegments.push({ base, buf });
        continue;
      }
      if (base < address) newSegments.push({ base, buf: buf.slice(0, address - base) });
      if (segEnd > end) newSegments.push({ base: end, buf: buf.slice(end - base) });
    }
    newSegments.push({ base: address, buf: data.slice() });
    newSegments.sort((a, b) => a.base - b.base);
    const merged: Segment[] = [];
    for (const seg of newSegments) {
      const last = merged[merged.length - 1];
      if (last !== undefined && last.base + last.buf.length === seg.base) {
        last.buf = concatBytes(last.buf, seg.buf);
      } else if (last !== undefined && last.base + last.buf.length > seg.base) {
        throw new Error("internal ArenaMemory overlap");
      } else {
        merged.push(seg);
      }
    }
    this.segments = merged;
  }

  /** Alias kept for parity with the Python oracle's `load = write`. */
  load(address: number, data: Uint8Array): void {
    this.write(address, data);
  }
}

function packMemoryInfo(region: MemoryRegion): Uint8Array {
  const buf = new Uint8Array(36); // 2 u64 + 5 u32
  const view = viewOf(buf);
  writeU64LE(view, 0, region.address);
  writeU64LE(view, 8, region.size);
  writeU32LE(view, 16, region.type);
  writeU32LE(view, 20, region.attributes);
  writeU32LE(view, 24, region.permissions);
  writeU32LE(view, 28, region.ipcReferences);
  writeU32LE(view, 32, region.deviceReferences);
  return buf;
}

type OracleOp = "memcpy" | "memmove" | "query" | "crc32" | "longjmp" | "ret";

function resolveFunction(fn: number, mainBase: number | null, sdkBase: number | null): OracleOp {
  const sdkOffsets: Array<[OracleOp, number]> = [
    ["memcpy", SDK_MEMCPY_VA],
    ["memmove", SDK_MEMMOVE_VA],
    ["query", SDK_QUERY_MEMORY_VA],
    ["crc32", SDK_CRC32_VA],
    ["longjmp", SDK_LONGJMP_BODY_VA],
  ];
  const mainOffsets: Array<[OracleOp, number]> = [["ret", MAIN_G_RET]];
  if (sdkBase !== null) {
    for (const [name, offset] of sdkOffsets) {
      if (fn === sdkBase + offset) return name;
    }
  }
  if (mainBase !== null) {
    for (const [name, offset] of mainOffsets) {
      if (fn === mainBase + offset) return name;
    }
  }
  if (sdkBase === null) {
    for (const [name, offset] of sdkOffsets) {
      if (fn > offset && fn >= 0x1000 && (fn & 0xfff) === (offset & 0xfff)) return name;
    }
  }
  if (mainBase === null) {
    for (const [name, offset] of mainOffsets) {
      if (fn > offset && fn >= 0x1000 && (fn & 0xfff) === (offset & 0xfff)) return name;
    }
  }
  throw new RangeError(`unknown fn 0x${fn.toString(16)} (no oracle implementation)`);
}

function queryRegion(memory: ArenaMemory, address: number): MemoryRegion {
  return memory.queryMemory(address);
}

/** Extract (Request, staged 0x200 A_PAD) from a Revision-1 combined datagram. */
function combinedRequestFromDatagram(combined: Uint8Array, aRegionBytes: number): [Request, Uint8Array] {
  if (combined.length < aRegionBytes) {
    throw new RangeError(`combined datagram is ${combined.length} B < A_REGION_BYTES ${aRegionBytes} B`);
  }
  const aPad = combined.slice(0, aRegionBytes);
  const { magic, count, dataLen, outputBytes } = parseRequestHeader(aPad);
  if (magic !== REQUEST_MAGIC) {
    throw new RangeError(
      `combined A_PAD has magic 0x${magic.toString(16)}, not a protocol-2 request ` +
        "(resend/shutdown B datagrams carry a zero A_PAD and are not semantic requests)",
    );
  }
  let reqLen: number;
  if (count === 0) {
    reqLen = REQUEST_HEADER_BYTES;
    if (dataLen !== 0 || outputBytes !== 0) {
      throw new RangeError("stop packet must have dataLen=outputBytes=0");
    }
  } else {
    if (count > MAX_CALLS || dataLen > MAX_DATA_BYTES || outputBytes > OUTPUT_BYTES) {
      throw new RangeError("request header exceeds protocol limits");
    }
    reqLen = REQUEST_HEADER_BYTES + align8(dataLen) + count * CALL_BYTES;
  }
  if (reqLen > aRegionBytes) {
    throw new RangeError(`request is ${reqLen} B > A_REGION_BYTES ${aRegionBytes} B; needs Milestone B fragmentation`);
  }
  if (aPad.slice(reqLen).some((b) => b !== 0)) {
    throw new RangeError("combined A_PAD has non-zero bytes after the request");
  }
  return [parseRequest(aPad.slice(0, reqLen)), aPad];
}

export interface ExecuteRequestOptions {
  readonly main?: number;
  readonly sdk?: number;
}

/**
 * Semantic oracle: execute one protocol-2 request against `memory`.
 *
 * Accepts either a raw engine request packet or a Revision-1 combined
 * datagram A_PAD(0x200) || B; a combined datagram stages its first 0x200
 * bytes at P+REQUEST_OFFSET, then interprets the request semantics. Executes
 * each record's fn with full 64-bit semantics and returns the exact
 * protocol-2 response bytes. count == 0 (stop) returns null (no reply).
 *
 * Known fns: sdk+0x581bd0 memcpy, sdk+0x581f18 memmove, sdk+0x3cd7f0
 * QueryMemory, sdk+0x3e18b0 nnutilZlib_crc32, main+0x160 ret. Any other fn
 * throws.
 */
export function executeRequest(P: number, requestBytes: Uint8Array, memory: ArenaMemory, options: ExecuteRequestOptions = {}): Uint8Array | null {
  checkAddr("P", P, 16);
  let req: Request;
  let staged: Uint8Array;
  try {
    req = parseRequest(requestBytes);
    staged = requestBytes;
  } catch (rawExc) {
    try {
      [req, staged] = combinedRequestFromDatagram(requestBytes, A_REGION_BYTES);
    } catch {
      throw rawExc;
    }
  }
  memory.write(P + REQUEST_OFFSET, staged);
  if (req.count === 0) return null;
  const sdkBase = options.sdk ?? memory.sdkBase;
  const mainBase = options.main ?? memory.mainBase;
  const results: number[] = [];
  for (const rec of req.records) {
    const op = resolveFunction(rec.fn, mainBase, sdkBase);
    if (op === "memcpy" || op === "memmove") {
      const [dst, src, length] = [rec.a0, rec.a1, rec.a2];
      if (length > OUTPUT_BYTES * 4 + 0x100000) {
        throw new RangeError(`${op} length implausible: 0x${length.toString(16)}`);
      }
      const data = memory.read(src, length);
      memory.write(dst, data);
      results.push(dst);
    } else if (op === "query") {
      const [outInfo, outScratch, address] = [rec.a0, rec.a1, rec.a2];
      const region = queryRegion(memory, address);
      memory.write(outInfo, packMemoryInfo(region));
      const zeroU32 = new Uint8Array(4);
      memory.write(outScratch, zeroU32);
      results.push(0);
    } else if (op === "crc32") {
      const init = rec.a0 & 0xffffffff;
      const [, ptr, length] = [rec.a0, rec.a1, rec.a2];
      const data = memory.read(ptr, length);
      results.push(crc32(data, init));
    } else if (op === "longjmp") {
      const slot = memory.read(P + RESUME_CTX_OFF, RESUME_CTX_BYTES);
      if (!slot.some((b) => b !== 0)) {
        throw new RangeError("resident-VM longjmp entry has no staged resume context");
      }
      results.push(RESIDENT_DONE_VALUE);
    } else if (op === "ret") {
      results.push(rec.a0);
    }
  }
  const outRegion = memory.read(P + OUTPUT_OFFSET, align8(req.outputBytes));
  const response = new Uint8Array(outRegion.length + results.length * 8);
  response.set(outRegion, 0);
  const view = viewOf(response);
  for (let i = 0; i < results.length; i++) {
    writeU64LE(view, outRegion.length + i * 8, results[i]!);
  }
  if (response.length !== expectedResponseLen(req.count, req.outputBytes)) {
    throw new Error("internal: oracle response length mismatch");
  }
  return response;
}

// ---------------------------------------------------------------------------
// Deterministic byte buffer with a chosen zlib CRC-32 (test/fixture helper).
// ---------------------------------------------------------------------------

/** Return a 4-byte LE tail x with crc32(prefix + x) == target. */
function solveCrcTail(prefix: Uint8Array, target: number): Uint8Array {
  const baseCrc = crc32(prefix, 0);
  const zeroCrc = crc32(new Uint8Array(4), baseCrc);
  const cols: number[] = [];
  for (let bit = 0; bit < 32; bit++) {
    const probe = new Uint8Array(4);
    const view = viewOf(probe);
    writeU32LE(view, 0, (1 << bit) >>> 0);
    cols.push((crc32(probe, baseCrc) ^ zeroCrc) >>> 0);
  }
  const basis = new Map<number, [number, number]>();
  for (let j = 0; j < 32; j++) {
    let v = cols[j]!;
    let c = (1 << j) >>> 0;
    while (v !== 0) {
      const p = 31 - Math.clz32(v);
      const entry = basis.get(p);
      if (entry) {
        v = (v ^ entry[0]) >>> 0;
        c = (c ^ entry[1]) >>> 0;
      } else {
        basis.set(p, [v, c]);
        break;
      }
    }
    if (v === 0) {
      throw new Error("CRC-32 tail basis is rank-deficient");
    }
  }
  let v = (target ^ zeroCrc) >>> 0;
  let c = 0;
  while (v !== 0) {
    const p = 31 - Math.clz32(v);
    const entry = basis.get(p);
    if (!entry) throw new Error("CRC-32 target not reachable with a 4-byte tail");
    v = (v ^ entry[0]) >>> 0;
    c = (c ^ entry[1]) >>> 0;
  }
  const tail = new Uint8Array(4);
  writeU32LE(viewOf(tail), 0, c >>> 0);
  if (crc32(concatBytes(prefix, tail), 0) !== (target >>> 0)) {
    throw new Error("CRC-32 tail solve failed verification");
  }
  return tail;
}

/**
 * Deterministic `length`-byte buffer whose zlib CRC-32 equals `target`.
 * With `template` (exactly `length` bytes), bytes [0:length-4] are kept from
 * the template and only the final 4 bytes are solved. Default: zeros +
 * solved 4-byte tail.
 */
export function crc32FixtureBytes(length: number, target: number, template?: Uint8Array): Uint8Array {
  if (length < 4) throw new RangeError(`length must be >= 4, got ${length}`);
  let prefix: Uint8Array;
  if (template === undefined) {
    prefix = new Uint8Array(length - 4);
  } else {
    if (template.length !== length) {
      throw new RangeError(`template length ${template.length} != length ${length}`);
    }
    prefix = template.slice(0, length - 4);
  }
  const tail = solveCrcTail(prefix, target >>> 0);
  return concatBytes(prefix, tail);
}
