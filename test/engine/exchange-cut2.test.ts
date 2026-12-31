// Cut-2 big-B (count > 5, including the BIG_B_MAX_CALLS pass split) and
// resident-VM coverage. Byte-diff/whole-response
// style, against the real, unmodified engine wire format — same pattern as
// `test/engine/qualify-gate.test.ts`, which already covers the Cut-1 fast executor path
// and its own lost-exec probe recovery (not repeated here).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { ConsoleExchange, MockConsole, NodeUdpTransport, CleanError } from "../../src/engine/index.ts";

const nativeRequire = createRequire(new URL("../../ns2jb/engine/", import.meta.url).pathname);
const { requestPacket, callRecord } = nativeRequire("./lib/native.cjs") as {
  requestPacket: (records: Buffer[], data: Buffer, outputBytes: number) => Uint8Array;
  callRecord: (base: number, offset: number, args: number[]) => Buffer;
};

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;
const MAIN_G_RET = 0x160;
const SDK_LONGJMP_BODY = 0x5ae034;
const SDK_MEMCPY = 0x581bd0;
const BIG_B_MAX_CALLS = 2044;

async function harness(exchangeOptions: Partial<ConstructorParameters<typeof ConsoleExchange>[0]> = {}) {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK });
  const transport = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  const exchange = new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, maxResendRetries: 2, responseTimeoutMs: 500, requestTimeoutMs: 8000, ...exchangeOptions });
  return {
    mock,
    exchange,
    async close() {
      await exchange.close();
      await mock.close();
    },
  };
}

function readU64LE(data: Uint8Array, offset: number): bigint {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(offset, true);
}

const TEST_TIMEOUT_MS = 15_000;

test("a Cut-2 big-B request (count > 5) round-trips through chunk-loader + activate", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    const count = 8;
    const records: Buffer[] = [];
    for (let i = 0; i < count; i++) records.push(callRecord(MAIN, MAIN_G_RET, [1000 + i * 7, 0, 0, 0]));
    const request = requestPacket(records, Buffer.alloc(0), 0);
    const response = await h.exchange.exchange(request);
    assert.ok(response);
    assert.equal(response!.length, count * 8);
    for (let i = 0; i < count; i++) assert.equal(readU64LE(response!, i * 8), BigInt(1000 + i * 7));
    assert.equal(h.mock.stats.activatesRun, 1);
    assert.equal(h.mock.stats.requestsExecuted, 1);
    assert.ok(h.mock.stats.loadersProcessed > 0, "count > 5 must chunk-load the request body and the big-B executor");
    assert.equal(h.mock.stats.unknownFns, 0);
    assert.equal(h.mock.stats.errors, 0);
  } finally {
    await h.close();
  }
});

test("a request past BIG_B_MAX_CALLS splits into passes, each record running exactly once", { timeout: 30_000 }, async () => {
  const h = await harness();
  try {
    const count = BIG_B_MAX_CALLS + 4; // forces a 2-pass split (2044 + 4)
    const records: Buffer[] = [];
    for (let i = 0; i < count; i++) records.push(callRecord(MAIN, MAIN_G_RET, [i, 0, 0, 0]));
    const request = requestPacket(records, Buffer.alloc(0), 0);
    const response = await h.exchange.exchange(request);
    assert.ok(response);
    assert.equal(response!.length, count * 8);
    for (let i = 0; i < count; i++) assert.equal(readU64LE(response!, i * 8), BigInt(i));
    assert.equal(h.mock.stats.activatesRun, 2, "2044 + 4 records must split into exactly two passes");
    assert.equal(h.mock.stats.requestsExecuted, 1, "only the final pass counts as the request completing");
    assert.equal(h.mock.stats.unknownFns, 0);
    assert.equal(h.mock.stats.errors, 0);
  } finally {
    await h.close();
  }
});

/** Builds the Cut-1 fast-path resident-VM request `runResidentVM`'s own exchange() calls make: memcpy(core state), longjmp(entry), memcpy(readback from user state). */
function buildResidentRequest(stateBase: number, userState: number, outAddr: number, entryCtx: number): Uint8Array {
  const records = [
    callRecord(SDK, SDK_MEMCPY, [stateBase, SDK + 0x900000, 8, 0]),
    callRecord(SDK, SDK_LONGJMP_BODY, [entryCtx, 1, 0, 0]),
    callRecord(SDK, SDK_MEMCPY, [outAddr, userState, 8, 0]),
  ];
  return requestPacket(records, Buffer.alloc(0), 0);
}

test("a resident-VM entry (one longjmp record) stages+verifies RESUME, runs once, and the configured outcome round-trips", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    const stateBase = SDK + 0x910000;
    const userState = SDK + 0x920000;
    const outAddr = SDK + 0x930000;
    const entryCtx = SDK + 0x940000;
    h.mock.residentTerminal = 3;
    h.mock.residentResult = 0xabcdef1122334455n;
    h.mock.residentStateWord = 0x1122334455667788n;

    const response = await h.exchange.exchange(buildResidentRequest(stateBase, userState, outAddr, entryCtx));
    assert.ok(response);
    assert.equal(readU64LE(response!, 0), BigInt(stateBase)); // record 0: memcpy returns its dst
    assert.equal(readU64LE(response!, 8), 0x52564d44n); // record 1: RESIDENT_DONE_VALUE
    assert.equal(readU64LE(response!, 16), BigInt(outAddr)); // record 2: memcpy returns its dst

    // The longjmp wrote the configured outcome into the core state block...
    assert.equal(readU64LE(h.mock.memory.read(stateBase + 0x60, 8), 0), h.mock.residentResult);
    assert.equal(readU64LE(h.mock.memory.read(stateBase + 0x68, 8), 0), BigInt(h.mock.residentTerminal));
    // ...and the VM user-state word, which record 2 then reads back into outAddr.
    assert.equal(readU64LE(h.mock.memory.read(outAddr, 8), 0), h.mock.residentStateWord);
    assert.equal(h.mock.stats.requestsExecuted, 1);
    assert.equal(h.mock.stats.unknownFns, 0);
  } finally {
    await h.close();
  }
});

test("a resident-VM entry with neither an uploaded frame nor a scripted outcome fails instead of inventing one", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness({ vmRequestTimeoutMs: 400, responseTimeoutMs: 200 });
  try {
    const stateBase = SDK + 0x990000;
    const entryCtx = SDK + 0x9a0000; // nothing was ever uploaded here
    await assert.rejects(() => h.exchange.exchange(buildResidentRequest(stateBase, SDK + 0x9b0000, SDK + 0x9c0000, entryCtx)));
    assert.equal(h.mock.stats.requestsExecuted, 0, "nothing may be reported as having run");
    assert.equal(h.mock.stats.residentRuns, 0);
    assert.match(String(h.mock.lastError?.message), /holds no uploaded frame and no outcome was scripted/);
  } finally {
    await h.close();
  }
});

test("a dropped resident-VM frag0 recovers through a barrier-confirmed lost-exec probe, without re-executing", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness({ vmRequestTimeoutMs: 300, responseTimeoutMs: 200 });
  try {
    const stateBase = SDK + 0x950000;
    const userState = SDK + 0x960000;
    const outAddr = SDK + 0x970000;
    const entryCtx = SDK + 0x980000;
    h.mock.residentTerminal = 1;
    h.mock.residentResult = 0x99n;
    h.mock.residentStateWord = 0xdeadbeefn;
    h.mock.dropFrag0Remaining = 1;

    const response = await h.exchange.exchange(buildResidentRequest(stateBase, userState, outAddr, entryCtx));
    assert.ok(response);
    assert.equal(readU64LE(response!, 8), 0x52564d44n);
    assert.equal(readU64LE(h.mock.memory.read(outAddr, 8), 0), h.mock.residentStateWord);
    assert.equal(h.mock.stats.requestsExecuted, 1, "the probe must recover the existing result, not re-run the records");
    assert.ok(h.exchange.stats.execProbes >= 1);
    assert.ok(h.exchange.stats.probeRecoveries >= 1);
    assert.ok(h.mock.stats.barriersServed >= 1, "a resident-VM timeout must confirm WAIT with a barrier-B before probing");
  } finally {
    await h.close();
  }
});

test("a RESUME context read-back mismatch refuses to send the executor (negative control)", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    const stateBase = SDK + 0x990000;
    const userState = SDK + 0x9a0000;
    const outAddr = SDK + 0x9b0000;
    const entryCtx = SDK + 0x9c0000;
    h.mock.corruptNextResumeContext = true;

    await assert.rejects(h.exchange.exchange(buildResidentRequest(stateBase, userState, outAddr, entryCtx)), (error: unknown) => {
      assert.ok(error instanceof CleanError);
      assert.match(error.message, /resume context read-back mismatch/);
      return true;
    });
    assert.equal(h.mock.stats.requestsExecuted, 0, "a refused resume verification must never let the executor run");
  } finally {
    await h.close();
  }
});
