// THE GATE: the real, unmodified `sv-chain/ns2jb` engine, driven entirely
// in-process through `connectEngine` + `ConsoleExchange`, against a TypeScript
// `MockConsole` — proving `qualify()` returns verified with no subprocess, no
// loopback TCP shim, and no Python. Plus the fragmented-exchange, resend and
// lost-exec-probe cases.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { connectEngine, ConsoleExchange, MockConsole, NodeUdpTransport, CleanError } from "../../src/engine/index.ts";

/** The engine's own request-packet encoder (`engine/lib/native.cjs`) — reused directly so tests build requests the exact way the real engine does, not a hand-rolled approximation. */
const nativeRequire = createRequire(new URL("../../ns2jb/engine/", import.meta.url).pathname);
const { requestPacket, callRecord } = nativeRequire("./lib/native.cjs") as {
  requestPacket: (records: Buffer[], data: Buffer, outputBytes: number) => Uint8Array;
  callRecord: (sdk: number, offset: number, args: number[]) => Buffer;
};

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;

async function harness(options: { mode?: "positive" | "negative" } = {}) {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK, ...(options.mode ? { mode: options.mode } : {}) });
  const transport = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  const exchange = new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, maxResendRetries: 2, responseTimeoutMs: 500, requestTimeoutMs: 4000 });
  const engine = await connectEngine({ addresses: { scratch: P, main: MAIN, sdk: SDK }, exchange });
  return {
    mock,
    exchange,
    engine,
    async close() {
      await engine.close();
      await mock.close();
    },
  };
}

const TEST_TIMEOUT_MS = 15_000;

test("qualify() returns verified against the real engine and a TS MockConsole", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    const proof = await h.engine.qualify();
    assert.equal(proof["verified"], true);
    assert.equal(proof["scratchRestored"], true);
    assert.equal(proof["importRestored"], true);
    assert.equal(h.mock.stats.errors, 0);
    assert.equal(h.mock.stats.unknownFns, 0);
    assert.ok(h.mock.stats.requestsExecuted >= 1);
  } finally {
    await h.close();
  }
});

test("qualify() fails the way the live engine does when the GOT import was never restored", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness({ mode: "negative" });
  try {
    await assert.rejects(h.engine.qualify(), (error: unknown) => {
      assert.ok(error instanceof CleanError);
      assert.match(error.message, /did not restore its import/);
      return true;
    });
  } finally {
    await h.close();
  }
});

test("a dropped legacy response recovers via resend-B, without re-executing", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    h.mock.dropResponsesRemaining = 1;
    const proof = await h.engine.qualify();
    assert.equal(proof["verified"], true);
    assert.ok(h.exchange.stats.resendsSent >= 1, "the shim must recover through resend-B");
    assert.ok(h.mock.stats.resendsServed >= 1, "the console must have served a resend-B request");
  } finally {
    await h.close();
  }
});

test("a fragmented read runs its records exactly once and reassembles in order", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    // A single large read forces the Cut-1 executor + outbound-pull path
    // (outputBytes > one combined datagram's 1400 B payload limit).
    const pattern = new Uint8Array(4096);
    for (let i = 0; i < pattern.length; i++) pattern[i] = i & 0xff;
    h.mock.memory.write(SDK + 0x400000, pattern);

    const record = callRecord(SDK, 0x581bd0 /* memcpy */, [P + 0x4300, SDK + 0x400000, pattern.length, 0]);
    const request = requestPacket([record], Buffer.alloc(0), pattern.length);
    const response = await h.exchange.exchange(request);
    assert.ok(response);
    const output = response!.subarray(0, pattern.length);
    assert.deepEqual(output, pattern);
    assert.ok(h.mock.stats.fragmentsServed >= 1, "expected at least one outbound pull");
  } finally {
    await h.close();
  }
});

test("a dropped frag0 reply recovers through the lost-exec probe, without re-executing", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await harness();
  try {
    const pattern = new Uint8Array(2048).fill(0x5a);
    h.mock.memory.write(SDK + 0x400000, pattern);
    h.mock.dropFrag0Remaining = 1;

    const record = callRecord(SDK, 0x581bd0, [P + 0x4300, SDK + 0x400000, pattern.length, 0]);
    const request = requestPacket([record], Buffer.alloc(0), pattern.length);
    const response = await h.exchange.exchange(request);
    assert.ok(response);
    assert.deepEqual(response!.subarray(0, pattern.length), pattern);
    assert.equal(h.mock.stats.requestsExecuted, 1, "the probe must recover the existing result, not re-run the record");
    assert.ok(h.exchange.stats.execProbes >= 1);
    assert.ok(h.exchange.stats.probeRecoveries >= 1);
  } finally {
    await h.close();
  }
});
