// The farewell path: a ":3" dialog on a run that reached kaiHEN, a ":(" dialog
// when a rung failed. The dialog always runs; `--force-close` additionally
// closes the game, but only after a success. The decision and the byte layout
// are pure and tested directly; the native calls are driven through the real
// run folder against the TypeScript `MockConsole`, which models game malloc,
// `ShowApplicationError` (records the arg) and `ExitProcessImpl` (sets a flag).
import { test } from "node:test";
import assert from "node:assert/strict";
import { ConsoleExchange, MockConsole, NodeUdpTransport } from "../../src/engine/index.ts";
import { buildErrorArg, farewellOutcome, setupRunFolder, showFarewell, type FarewellNative, type RungName, type RungResult } from "../../src/ladder/index.ts";

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;

function result(stage: RungName, passed: boolean): RungResult {
  return { stage, passed, verdict: passed ? "PASS" : "FAIL", detail: {}, timing: { totalMs: 0 }, threadsRetained: false, cleanup: {}, error: passed ? null : "boom" };
}

const KAIHEN: readonly RungName[] = ["ro-preflight", "ro-hold", "hen-start"];

test("farewellOutcome: success only when every rung passed and hen-start is last", () => {
  assert.equal(farewellOutcome(KAIHEN.map((s) => result(s, true)), KAIHEN), "success");
});

test("farewellOutcome: any failure is a failure", () => {
  const results = [result("ro-preflight", true), result("ro-hold", false)];
  assert.equal(farewellOutcome(results, KAIHEN), "failure");
});

test("farewellOutcome: an all-passed run that is not a kaiHEN run says nothing", () => {
  const stages: readonly RungName[] = ["inspect-mounts", "session"];
  assert.equal(farewellOutcome(stages.map((s) => result(s, true)), stages), null);
});

test("farewellOutcome: all passed but a short run that stopped before hen-start says nothing", () => {
  // Fewer results than requested stages — the ladder stopped early without a FAIL recorded here.
  const results = [result("ro-preflight", true)];
  assert.equal(farewellOutcome(results, KAIHEN), null);
});

test("buildErrorArg: 0x1014 bytes, correct fields, everything else zero", () => {
  const arg = buildErrorArg(2000, ":3");
  assert.equal(arg.length, 0x1014);
  const view = new DataView(arg.buffer);
  assert.equal(view.getUint16(0x00, true), 0x0102);
  assert.equal(view.getUint32(0x08, true), 2000);
  assert.equal(Buffer.from(arg.subarray(0x0c, 0x11)).toString("ascii"), "en-US");
  assert.equal(arg[0x11], 0); // language code NUL-terminated
  assert.equal(arg[0x14], 0x3a); // ':'
  assert.equal(arg[0x15], 0x33); // '3'
  assert.equal(arg[0x16], 0); // dialog NUL-terminated
  assert.equal(arg[0x814], 0x3a); // full-screen copy
  assert.equal(arg[0x815], 0x33);
  // The gap between the two fields is untouched.
  assert.ok(arg.subarray(0x17, 0x814).every((b) => b === 0));
});

async function harness(): Promise<{ mock: MockConsole; native: FarewellNative; close(): Promise<void> }> {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK });
  const transport = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  const exchange = new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, responseTimeoutMs: 500, requestTimeoutMs: 4000 });
  const runFolder = await setupRunFolder({ addresses: { scratch: P, main: MAIN, sdk: SDK }, exchange });
  return {
    mock,
    native: runFolder.engine.native as FarewellNative,
    async close() {
      await runFolder.close();
      await mock.close();
    },
  };
}

test("showFarewell success without --force-close: a ':3' dialog, game left running", { timeout: 15_000 }, async () => {
  const h = await harness();
  try {
    await showFarewell(h.native, { sdk: SDK, scratch: P }, "success", false);
    assert.ok(h.mock.lastApplicationError, "the error applet was shown");
    assert.equal(h.mock.lastApplicationError!.length, 0x1014);
    assert.equal(h.mock.lastApplicationError![0x14], 0x3a); // ':'
    assert.equal(h.mock.lastApplicationError![0x15], 0x33); // '3'
    assert.equal(h.mock.exited, false, "the dialog alone must not force-close");
  } finally {
    await h.close();
  }
});

test("showFarewell success with --force-close: a ':3' dialog, then the game is closed", { timeout: 15_000 }, async () => {
  const h = await harness();
  try {
    await showFarewell(h.native, { sdk: SDK, scratch: P }, "success", true);
    assert.ok(h.mock.lastApplicationError, "the error applet was shown");
    assert.equal(h.mock.lastApplicationError![0x14], 0x3a); // ':'
    assert.equal(h.mock.lastApplicationError![0x15], 0x33); // '3'
    assert.equal(h.mock.exited, true);
  } finally {
    await h.close();
  }
});

test("showFarewell failure: a ':(' dialog, and the game is left running even with --force-close", { timeout: 15_000 }, async () => {
  const h = await harness();
  try {
    await showFarewell(h.native, { sdk: SDK, scratch: P }, "failure", true);
    assert.ok(h.mock.lastApplicationError, "the error applet was shown");
    assert.equal(h.mock.lastApplicationError![0x14], 0x3a); // ':'
    assert.equal(h.mock.lastApplicationError![0x15], 0x28); // '('
    assert.equal(h.mock.exited, false, "a failed run must not force-close");
  } finally {
    await h.close();
  }
});
