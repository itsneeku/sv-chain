// Tier B: the real, unmodified engine stage modules
// (`switch2/app/inspect-mounts.cjs`, `switch2/memory/session.cjs`, …),
// driven through `@sv-chain/ladder`'s run folder + rung bodies, against a
// TypeScript `MockConsole` — the same pattern as `@sv-chain/engine`'s gate, one
// layer up.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ConsoleExchange, MockConsole, NodeUdpTransport } from "../../src/engine/index.ts";
import { contextFromRunFolder, ladderSucceeded, runInspectMounts, runResidentCore, runRoPreflight, runSaveSpace, runScratchPreflight, runSession, runSetupAccounting, runStage2, runWorkerPool, setupRunFolder, type RungName, type RungResult, type RunFolder } from "../../src/ladder/index.ts";

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;

function result(stage: RungName, passed: boolean, threadsRetained = false): RungResult {
  return { stage, passed, verdict: passed ? "PASS" : "FAIL", detail: {}, timing: { totalMs: 0 }, threadsRetained, cleanup: {}, error: passed ? null : "boom" };
}

test("ladderSucceeded: true only when every requested rung ran and passed with no retained threads", () => {
  const stages: readonly RungName[] = ["inspect-mounts", "session"];
  assert.equal(ladderSucceeded(stages, stages.map((s) => result(s, true))), true);
  assert.equal(ladderSucceeded(stages, [result("inspect-mounts", true), result("session", false)]), false);
  assert.equal(ladderSucceeded(stages, [result("inspect-mounts", true)]), false, "a ladder that stopped early is not a success");
  assert.equal(ladderSucceeded(stages, [result("inspect-mounts", true, true), result("session", true)]), false, "retained threads fail the rung that caused them");
});

async function harness(mockOptions: { mainPermissions?: number } = {}): Promise<{ mock: MockConsole; runFolder: RunFolder; close(): Promise<void> }> {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK, ...mockOptions });
  const transport = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  const exchange = new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, responseTimeoutMs: 500, requestTimeoutMs: 4000 });
  const runFolder = await setupRunFolder({ addresses: { scratch: P, main: MAIN, sdk: SDK }, exchange });
  return {
    mock,
    runFolder,
    async close() {
      await runFolder.close();
      await mock.close();
    },
  };
}

test("session: connect, write/readOwned round-trip, and clean cleanup against the real frozen Session", { timeout: 15_000 }, async () => {
  const h = await harness();
  try {
    // The live 256 KiB, chunked through loader-B exactly as a live run
    // sends it.
    const result = await runSession(contextFromRunFolder(h.runFolder));
    assert.equal(result.verdict, "PASS", JSON.stringify(result, null, 2));
    assert.equal(result.threadsRetained, false);
    const roundtrip = result.detail["roundtrip"] as { matched: boolean };
    assert.equal(roundtrip.matched, true);
  } finally {
    await h.close();
  }
});

test("inspect-mounts: the main+0x2011b0 pre-check passes, with permissions=5/attributes=0", { timeout: 15_000 }, async () => {
  const h = await harness();
  try {
    const result = await runInspectMounts(contextFromRunFolder(h.runFolder));
    // The mount-table walk itself is not modeled by MockConsole (see the
    // package's report) — this asserts the real pre-check this rung exists
    // for, not a fabricated end-to-end pass.
    const region = result.detail["mainRegion"] as { permissions: number; attributes: number } | undefined;
    assert.ok(region, "the pre-check must have run and recorded the queried region");
    assert.equal(region.permissions, 5);
    assert.equal(region.attributes, 0);
  } finally {
    await h.close();
  }
});

test("inspect-mounts: the pre-check fails closed when main is not RX", { timeout: 15_000 }, async () => {
  const h = await harness({ mainPermissions: 3 });
  try {
    const result = await runInspectMounts(contextFromRunFolder(h.runFolder));
    assert.equal(result.verdict, "FAIL");
    assert.match(result.error ?? "", /not RX\/attributes-0/);
  } finally {
    await h.close();
  }
});

test("resident-core: the console runs the uploaded VM and gives back the program's own result, three times over", { timeout: 30_000 }, async () => {
  const h = await harness();
  try {
    const result = await runResidentCore(contextFromRunFolder(h.runFolder));
    assert.equal(result.verdict, "PASS", JSON.stringify(result, null, 2));
    const runs = result.detail["runs"] as Array<{ terminal: string; result: string; stateWord: string }>;
    assert.equal(runs.length, 3, "re-entry is the point of this rung: one run proves nothing");
    for (const run of runs) {
      assert.equal(run.terminal, "success");
      // buildTinyResidentProgram's own two words. Nothing in the mock knows
      // them: they can only come from running the uploaded rows.
      assert.equal(run.result, 0x123456789abcdef0n.toString());
      assert.equal(run.stateWord, 0x53a6e17c0d5f1234n.toString());
    }
    assert.equal(h.mock.stats.residentRuns, 3, "every run must have gone through the frame, not a scripted outcome");
  } finally {
    await h.close();
  }
});

test("worker-pool: three real threads run a generation and are joined through 'stopped'", { timeout: 60_000 }, async () => {
  const h = await harness();
  try {
    const result = await runWorkerPool(contextFromRunFolder(h.runFolder));
    assert.equal(result.verdict, "PASS", JSON.stringify(result, null, 2));
    const generation = result.detail["generation"] as { results: Array<{ worker: number; values: string[] }> };
    // Each worker's plan returns 0x100000 + worker*0x10 + 1 and + 2; the
    // values appear only if that worker's own frame really ran.
    assert.deepEqual(
      generation.results.map((item) => item.values),
      [0, 1, 2].map((index) => [(0x100000 + index * 0x10 + 1).toString(), (0x100000 + index * 0x10 + 2).toString()]),
    );
    const stop = result.detail["stop"] as { joined: Array<{ terminal: string }>; threadsRemaining: number };
    assert.deepEqual(
      stop.joined.map((worker) => worker.terminal),
      ["stopped", "stopped", "stopped"],
    );
    assert.equal(stop.threadsRemaining, 0);
    assert.equal(result.threadsRetained, false);
  } finally {
    await h.close();
  }
});

// Wiring smoke test, not a functional gate: these rungs drive the console's
// own `nn::fs` service over CMIF (`svcSendSyncRequest`), which the offline
// MockConsole does not answer — they cannot PASS offline. What this proves is
// that the port reaches the real frozen engine module and fails on an actual
// engine-raised reason, never a wiring bug (wrong require path, wrong
// argument shape) surfacing as an unstructured crash.
for (const [name, run] of [
  ["scratch-preflight", (ctx: Parameters<typeof runInspectMounts>[0]) => runScratchPreflight(ctx)],
  ["save-space", runSaveSpace],
  ["setup-accounting", runSetupAccounting],
  ["stage2", runStage2],
  // ro-preflight is the one RO rung that needs no acquisition, so it is the
  // only one this harness can reach at all (R2-R5 and R8 read
  // real fsp-srv memory, and a mock that passed them would be a tautology).
  ["ro-preflight", runRoPreflight],
] as const) {
  test(`${name}: reaches the real frozen engine module and fails closed, not crashed, offline`, { timeout: 15_000 }, async () => {
    const h = await harness();
    try {
      const result = await run(contextFromRunFolder(h.runFolder));
      assert.equal(result.stage, name);
      assert.equal(result.verdict, "FAIL");
      assert.equal(typeof result.error, "string");
      assert.ok((result.error as string).length > 0);
    } finally {
      await h.close();
    }
  });
}
