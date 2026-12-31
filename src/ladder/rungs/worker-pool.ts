/**
 * Rung 4 — worker-pool: three workers pinned to cores 1/4/5, one generation
 * run through the real `stage2-worker-pool.cjs`, then a clean stop. The core
 * indices, gate/result offsets and expected values are the numbers proven on
 * hardware.
 */
import { withSession, sessionCleanupCheck, type SessionHandle } from "../with-session.ts";
import type { RungContext, RungResult } from "../types.ts";

const WORKER_COUNT = 3;
const REQUESTED_CORES = [1, 4, 5] as const;
const GENERATION_TIMEOUT_MS = 30_000;

interface SdkFunctionCode {
  readonly offset: number;
}

export async function runWorkerPool(ctx: RungContext): Promise<RungResult> {
  return withSession(
    ctx,
    "worker-pool",
    async (s: SessionHandle, live, detail) => {
      const { code, SENTINEL, verifyWorkerCode } = ctx.requireRun("./switch2/app/worker.cjs") as { code: Record<string, SdkFunctionCode>; SENTINEL: bigint; verifyWorkerCode: (s: unknown) => Promise<void> };
      const affinity = ctx.requireRun("./switch2/app/affinity.cjs") as { available: (s: unknown) => Promise<bigint> };
      const events = ctx.requireRun("./switch2/app/events.cjs") as {
        code: Record<string, SdkFunctionCode>;
        verify: (s: unknown) => Promise<void>;
        initializeMany: (s: unknown, addresses: readonly number[]) => Promise<void>;
        signal: (s: unknown, address: number) => Promise<void>;
      };
      const native = ctx.requireRun("./switch2/app/native-worker.cjs");
      const pool = ctx.requireRun("./switch2/memory/stage2-worker-pool.cjs") as {
        prepare: (s: unknown, live: unknown, native: unknown, affinity: unknown, events: unknown, code: unknown, options: Record<string, unknown>) => Promise<void>;
        beginSeries: (state: Record<string, unknown>) => number;
        finishSeries: (state: Record<string, unknown>, options: { startGeneration: number; waves: number }) => void;
        stop: (s: unknown, native: unknown, events: unknown, state: Record<string, unknown>) => Promise<{ waves: number; workers: Array<{ thread: unknown; terminal: string }> }>;
      };

      await verifyWorkerCode(s);
      const mask = await affinity.available(s);
      detail["cores"] = `0x${mask.toString(16)}`;
      await events.verify(s);

      const masks = REQUESTED_CORES.map((core) => {
        const bit = 1n << BigInt(core);
        if ((mask & bit) === 0n) throw new Error(`available core mask 0x${mask.toString(16)} lacks core ${core}`);
        return bit;
      });

      const b = s.base;
      const startGates = [b + 0x30000, b + 0x30100];
      const completionGates = Array.from({ length: WORKER_COUNT }, (_, index) => b + 0x30200 + index * 0x100);
      const stopFlag = b + 0x30500;
      const resultBanks = [b + 0x4a000, b + 0x4b000];
      const sentinelTemplate = b + 0x4c000;
      const completionResultBanks = [b + 0x4d000, b + 0x4e000];
      const identity = Number(live["sdk"]) + code["identity64"]!.offset;
      const expected: bigint[][] = [];
      const plans = [];
      for (let index = 0; index < WORKER_COUNT; index++) {
        const baseValue = 0x100000n + BigInt(index) * 0x10n;
        const values = [baseValue + 1n, baseValue + 2n];
        expected.push(values);
        plans.push([
          { function: Number(live["sdk"]) + events.code["wait"]!.offset, args: [startGates[0], 0, 0, 0], name: "generation-gate" },
          { function: identity, args: [values[0], 0, 0, 0], name: "value0" },
          { function: identity, args: [values[1], 0, 0, 0], name: "value1" },
        ]);
      }
      const state: Record<string, unknown> = { workers: [], startGates, completionGates, stopFlag, resultBanks, completionResultBanks, sentinelTemplate };
      await events.initializeMany(s, [...startGates, ...completionGates]);
      const initialGates = await s.readOwnedMany(completionGates.map((address) => ({ address, bytes: 8 })));

      const prepareStarted = Date.now();
      try {
        await pool.prepare(s, live, native, affinity, events, code, { plans, base: b, masks, label: `stage-worker-pool-${Date.now()}`, state });
      } finally {
        detail["prepareMs"] = Date.now() - prepareStarted;
      }
      const workers = state["workers"] as Array<{ thread: unknown; resultBases: number[]; resultBytes: number; joined?: boolean }>;
      detail["workerCount"] = WORKER_COUNT;
      detail["coreIndices"] = REQUESTED_CORES;
      detail["masks"] = masks.map((value) => value.toString());
      detail["threads"] = workers.map((worker) => String(worker.thread));

      const generation = pool.beginSeries(state);
      await events.signal(s, (state["startGates"] as number[])[generation]!);
      const deadline = Date.now() + GENERATION_TIMEOUT_MS;
      let completionBytes: Buffer;
      for (;;) {
        completionBytes = await s.readOwned((state["completionResultBanks"] as number[])[generation]!, WORKER_COUNT * 8);
        let complete = true;
        for (let index = 0; index < WORKER_COUNT; index++) {
          if (completionBytes.readBigUInt64LE(index * 8) === SENTINEL) {
            complete = false;
            break;
          }
        }
        if (complete) break;
        if (Date.now() >= deadline) throw new Error("worker-pool generation did not complete");
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      const completionValues: string[] = [];
      for (let index = 0; index < WORKER_COUNT; index++) completionValues.push(completionBytes.readBigUInt64LE(index * 8).toString());
      const afterGates = await s.readOwnedMany(completionGates.map((address) => ({ address, bytes: 8 })));
      const gatesObserved = afterGates.map((bytes, index) => !bytes.equals(initialGates[index]!));
      if (!gatesObserved.every(Boolean)) throw new Error(`not every completion gate was observed: ${JSON.stringify(gatesObserved)}`);

      const results: Array<{ worker: number; thread: string; values: string[] }> = [];
      for (let index = 0; index < WORKER_COUNT; index++) {
        const worker = workers[index]!;
        const raw = await s.readOwned(worker.resultBases[generation]!, worker.resultBytes);
        const slots: string[] = [];
        for (let slot = 0; slot < worker.resultBytes / 8; slot++) {
          const value = raw.readBigUInt64LE(slot * 8);
          if (value === SENTINEL) throw new Error(`worker ${index} result slot ${slot} is still SENTINEL`);
          slots.push(value.toString());
        }
        const expectedSlots = expected[index]!.map((value) => value.toString());
        if (JSON.stringify(slots) !== JSON.stringify(expectedSlots)) throw new Error(`worker ${index} results ${JSON.stringify(slots)} != ${JSON.stringify(expectedSlots)}`);
        results.push({ worker: index, thread: String(worker.thread), values: slots });
      }
      pool.finishSeries(state, { startGeneration: generation, waves: 1 });
      detail["generation"] = { start: generation, after: state["generation"], waves: state["waves"], completionValues, gatesObserved, results };

      const stopStarted = Date.now();
      let stopResult;
      try {
        stopResult = await pool.stop(s, native, events, state);
      } catch (error) {
        detail["stop"] = { error: error instanceof Error ? error.message : String(error), threads: [...s.threads].map(String) };
        throw error;
      } finally {
        detail["stopMs"] = Date.now() - stopStarted;
      }
      const joined = stopResult.workers.map((worker) => ({ thread: String(worker.thread), terminal: worker.terminal }));
      detail["stop"] = { waves: stopResult.waves, joined, stopped: state["stopped"], threadsRemaining: s.threads.size, joinedFlags: workers.map((worker) => worker.joined) };
      if (stopResult.waves !== 1 || joined.length !== WORKER_COUNT || !joined.every((worker) => worker.terminal === "stopped")) {
        throw new Error("worker-pool stop did not join every worker through stopped");
      }
      if (!state["stopped"] || !workers.every((worker) => worker.joined)) throw new Error("worker-pool state is not fully joined after stop");
      if (s.threads.size !== 0) throw new Error(`worker-pool retained ${s.threads.size} thread(s) after stop`);
      return true;
    },
    sessionCleanupCheck,
  );
}
