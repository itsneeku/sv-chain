#!/usr/bin/env node
// Deterministic golden vectors for the Violet protocol-2 serve contract
//
// This script only READS the engine's own requestPacket / parseResponse /
// callRecord / stopPacket exports from engine/lib/native.cjs (it does not
// modify the engine).  It emits a golden JSON array of
// {name, request_hex, count, dataLen, outputBytes, response_hex} objects:
// every qualify exchange kind, a 2-4 record mixed request, and the stop packet.
//
// The fixed fixture addresses/data below match serve_proto.GOLDEN_FIXTURE.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const {
  callRecord, requestPacket, parseResponse, stopPacket,
} = require('../engine/lib/native.cjs');

const MAIN = 0x7100000000;
const SDK = 0x68000000;
const P = 0x62000000;
const SLOT = P + 0x10000;
const GOT_ADDR = MAIN + 0x46c9a10;
const OUT = P + 0x4300;
const INPUT = P + 0x40020;

const SLOT_INITIAL = Buffer.from(
  Array.from({length: 64}, (_, i) => (0xA0 + i) & 0xFF));
const MARKER = Buffer.from(
  Array.from({length: 64}, (_, i) => (0x10 + 3 * i) & 0xFF));
const MULTI_DATA = Buffer.from(
  Array.from({length: 32}, (_, i) => (0x40 + i) & 0xFF));
const WRITE_TARGET = P + 0xE0000;   // Milestone-B synthetic target (arena free)
const LARGE_WRITE_DATA = Buffer.from(
  Array.from({length: 4096}, (_, i) => (0x20 + 5 * i) & 0xFF));

const SDK_MEMCPY = 0x581bd0;
const SDK_MEMMOVE = 0x581f18;
const SDK_QUERY = 0x3cd7f0;
const SDK_CRC32 = 0x3e18b0;

const align8 = value => (value + 7) & ~7;
const u64 = value => {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(value));
  return buf;
};
const align8Buffer = bytes => {
  const out = Buffer.alloc(align8(bytes.length));
  bytes.copy(out);
  return out;
};

function memoryInfo(address, size, type, attributes, permissions) {
  const buf = Buffer.alloc(64);
  buf.writeBigUInt64LE(BigInt(address), 0);
  buf.writeBigUInt64LE(BigInt(size), 8);
  buf.writeUInt32LE(type >>> 0, 16);
  buf.writeUInt32LE(attributes >>> 0, 20);
  buf.writeUInt32LE(permissions >>> 0, 24);
  buf.writeUInt32LE(0, 28);
  buf.writeUInt32LE(0, 32);
  return buf;
}

const SDK_REGION = memoryInfo(SDK, 0x5d6000, 3, 0, 5);
const ARENA_REGION = memoryInfo(P, 0x1af000, 5, 0, 3);
const MAIN_REGION = memoryInfo(MAIN, 0x4700000, 3, 0, 5);

function crc32(buf) {
  if (typeof zlib.crc32 === 'function') return zlib.crc32(buf) >>> 0;
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let b = 0; b < 8; b++)
      crc = (crc >>> 1) ^ (0xEDB88320 & -(crc & 1));
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

// Build the exact protocol-2 response frame from the fixture's semantics and
// validate it with the engine's own parseResponse (not a re-implementation).
function responseFrame(count, outputBytes, output, results) {
  if (output.length !== outputBytes)
    throw Error('fixture response output length mismatch');
  const body = Buffer.concat([
    align8Buffer(output),
    ...results.map(r => u64(r)),
  ]);
  const parsed = parseResponse(body, count, outputBytes);
  if (!parsed.output.equals(output))
    throw Error('parseResponse output mismatch');
  parsed.results.forEach((value, index) => {
    if (value !== BigInt(results[index])) throw Error('parseResponse result mismatch');
  });
  return body;
}

const vectors = [];
function pushRequest(name, request, count, dataLen, outputBytes, response) {
  vectors.push({
    name,
    request_hex: request.toString('hex'),
    count,
    dataLen,
    outputBytes,
    response_hex: response === null ? null : response.toString('hex'),
  });
}

// 1. qualify: native.query(a.sdk) -> QueryMemory(output, output+0x40, sdk, 0)
{
  const records = [callRecord(SDK, SDK_QUERY, [OUT, OUT + 0x40, SDK, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 0x40);
  const response = responseFrame(1, 0x40, SDK_REGION, [0]);
  pushRequest('qualify_query_sdk', request, 1, 0, 0x40, response);
}

// 2. qualify: native.call(0x3e18b0, 0, a.sdk, 0x5d6000)
{
  const records = [callRecord(SDK, SDK_CRC32, [0, SDK, 0x5d6000, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 0);
  const response = responseFrame(1, 0, Buffer.alloc(0), [4191017850]);
  pushRequest('qualify_crc_sdk', request, 1, 0, 0, response);
}

// 3. qualify guard: QueryMemory for the arena scratch slot (P+0x10000)
{
  const records = [callRecord(SDK, SDK_QUERY, [OUT, OUT + 0x40, SLOT, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 0x40);
  const response = responseFrame(1, 0x40, ARENA_REGION, [0]);
  pushRequest('qualify_guard_query_arena', request, 1, 0, 0x40, response);
}

// 4. qualify guard: QueryMemory for the got slot (main+0x46c9a10)
{
  const records = [callRecord(SDK, SDK_QUERY, [OUT, OUT + 0x40, GOT_ADDR, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 0x40);
  const response = responseFrame(1, 0x40, MAIN_REGION, [0]);
  pushRequest('qualify_guard_query_main', request, 1, 0, 0x40, response);
}

// 5. qualify: read 64 B from the slot (memcpy(output, slot, 64, 0))
{
  const records = [callRecord(SDK, SDK_MEMCPY, [OUT, SLOT, 64, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 64);
  const response = responseFrame(1, 64, SLOT_INITIAL, [OUT]);
  pushRequest('qualify_read_64', request, 1, 0, 64, response);
}

// 6. qualify: write 64 B to the slot (memmove(slot, this.input, 64, 0))
{
  const records = [callRecord(SDK, SDK_MEMMOVE, [SLOT, INPUT, 64, 0])];
  const request = requestPacket(records, MARKER, 0);
  const response = responseFrame(1, 0, Buffer.alloc(0), [SLOT]);
  pushRequest('qualify_write_64', request, 1, 64, 0, response);
}

// 7. qualify: read the got slot (8 B: memmove address sdk+0x581f18)
{
  const records = [callRecord(SDK, SDK_MEMCPY, [OUT, GOT_ADDR, 8, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 8);
  const got = Buffer.alloc(8);
  got.writeBigUInt64LE(BigInt(SDK + SDK_MEMMOVE), 0);
  const response = responseFrame(1, 8, got, [OUT]);
  pushRequest('qualify_read_got_8', request, 1, 0, 8, response);
}

// 8. multi-record: query + write + read + crc over the request's data section
{
  const records = [
    callRecord(SDK, SDK_QUERY, [OUT, OUT + 0x40, SDK, 0]),
    callRecord(SDK, SDK_MEMMOVE, [SLOT, INPUT, MULTI_DATA.length, 0]),
    callRecord(SDK, SDK_MEMCPY, [OUT, SLOT, MULTI_DATA.length, 0]),
    callRecord(SDK, SDK_CRC32, [0, OUT, MULTI_DATA.length, 0]),
  ];
  const request = requestPacket(records, MULTI_DATA, MULTI_DATA.length);
  const multiCrc = crc32(MULTI_DATA);
  const response = responseFrame(4, MULTI_DATA.length, MULTI_DATA,
    [0, SLOT, OUT, multiCrc]);
  pushRequest('multi_query_write_read_crc', request, 4, MULTI_DATA.length,
    MULTI_DATA.length, response);
}

// 9. stop: 0x20-byte header with count=0; no reply expected
{
  const request = stopPacket();
  if (request.length !== 0x20 || request.readBigUInt64LE(8) !== 0n)
    throw Error('stopPacket shape changed');
  pushRequest('stop', request, 0, 0, 0, null);
}

// --- Milestone B golden vectors ---
// 10. large WRITE (4 KiB data body, count=1): memmove(target, input, 4096)
{
  const records = [callRecord(SDK, SDK_MEMMOVE, [WRITE_TARGET, INPUT, 4096, 0])];
  const request = requestPacket(records, LARGE_WRITE_DATA, 0);
  const response = responseFrame(1, 0, Buffer.alloc(0), [WRITE_TARGET]);
  pushRequest('large_write_4k', request, 1, 4096, 0, response);
}

// 11. large-output READ (4 KiB outputBytes, count=1): memcpy(output, target, 4096)
{
  const records = [callRecord(SDK, SDK_MEMCPY, [OUT, WRITE_TARGET, 4096, 0])];
  const request = requestPacket(records, Buffer.alloc(0), 4096);
  const response = responseFrame(1, 4096, LARGE_WRITE_DATA, [OUT]);
  pushRequest('large_read_4k', request, 1, 0, 4096, response);
}

// 12. count>6 (count=8): eight plain-ret records, result_i = a0 = i+1
{
  const records = Array.from({length: 8}, (_, i) =>
    callRecord(MAIN, 0x160, [i + 1, 0, 0, 0]));
  const request = requestPacket(records, Buffer.alloc(0), 0);
  const response = responseFrame(8, 0, Buffer.alloc(0),
    Array.from({length: 8}, (_, i) => i + 1));
  pushRequest('count8_ret', request, 8, 0, 0, response);
}

// 13. boundary count=1753 (max B-capacity count): stored gzip+sha256 only
{
  const records = Array.from({length: 1753}, (_, i) =>
    callRecord(MAIN, 0x160, [i, 0, 0, 0]));
  const request = requestPacket(records, Buffer.alloc(0), 0);
  const response = responseFrame(1753, 0, Buffer.alloc(0),
    Array.from({length: 1753}, (_, i) => i));
  const sha = h => crypto.createHash('sha256').update(h).digest('hex');
  vectors.push({
    name: 'boundary_count_1753',
    count: 1753,
    dataLen: 0,
    outputBytes: 0,
    request_len: request.length,
    response_len: response.length,
    request_sha256: sha(request),
    response_sha256: sha(response),
    request_gzip_b64: zlib.gzipSync(request, {level: 9}).toString('base64'),
    response_gzip_b64: zlib.gzipSync(response, {level: 9}).toString('base64'),
  });
}

const outPath = path.resolve(__dirname, '..', '..', '..', 'validator', 'golden.json');
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n');
process.stdout.write(
  `wrote ${outPath} (${vectors.length} vectors, ` +
  `${vectors.map(v => v.name).join(', ')})\n`);
