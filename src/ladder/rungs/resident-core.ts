/**
 * Rung 3 — resident-core. The program content, state/result words and session
 * layout (0x2200000 / 0x220d000 / 0x2230000 offsets) are the values proven on
 * hardware, carried over unchanged rather than reauthored.
 */
import { withSession, sessionCleanupCheck, type SessionHandle } from "../with-session.ts";
import type { RungContext, RungResult } from "../types.ts";

const STATE_WORD = 0x53a6e17c0d5f1234n;
const RESULT_WORD = 0x123456789abcdef0n;
export const RESIDENT_CORE_REPEAT_DEFAULT = 3;

interface SdkFunctionCode {
  readonly offset: number;
}

interface ResidentProgram {
  readonly state: Buffer;
  readonly entry: "success";
  readonly prefix: ReadonlyArray<{ function: number; args: readonly [number, number, number, number]; name: string }>;
  readonly blocks: Readonly<Record<string, { calls: ReadonlyArray<{ function: number; args: readonly [bigint | number, bigint | number, number, number]; name: string }> }>>;
}

/** Live-proven on hardware: stores `stateWord` at `stateBase`, then returns `resultWord` — exactly what `runResidentVM`'s re-entry check needs. */
export function buildTinyResidentProgram(options: { sdk: number; code: Record<string, SdkFunctionCode>; stateBase: number; stateWord: bigint; resultWord: bigint }): ResidentProgram {
  const identity = options.sdk + options.code["identity64"]!.offset;
  const store64 = options.sdk + options.code["store64"]!.offset;
  return {
    state: Buffer.alloc(8),
    entry: "success",
    prefix: [{ function: identity, args: [0x51, 0, 0, 0], name: "tiny-prefix" }],
    blocks: {
      success: {
        calls: [
          { function: store64, args: [options.stateBase, options.stateWord, 0, 0], name: "tiny-store-state" },
          { function: identity, args: [options.resultWord, 0, 0, 0], name: "tiny-result" },
        ],
      },
    },
  };
}

export interface RunResidentCoreOptions {
  readonly repeat?: number;
}

export async function runResidentCore(ctx: RungContext, options: RunResidentCoreOptions = {}): Promise<RungResult> {
  const repeat = options.repeat ?? RESIDENT_CORE_REPEAT_DEFAULT;
  if (repeat < 2) throw new RangeError("resident-core needs repeat >= 2 to prove re-entry");
  return withSession(
    ctx,
    "resident-core",
    async (s: SessionHandle, live, detail) => {
      const { code, verifyWorkerCode } = ctx.requireRun("./switch2/app/worker.cjs") as { code: Record<string, SdkFunctionCode>; verifyWorkerCode: (s: unknown) => Promise<void> };
      const affinity = ctx.requireRun("./switch2/app/affinity.cjs") as { available: (s: unknown) => Promise<bigint> };
      const synchronous = ctx.requireRun("./switch2/app/synchronous.cjs") as {
        prepareResidentVM: (
          s: unknown,
          options: unknown,
          label: string,
        ) => Promise<{ core: { frameSha256: string; stateSha256: string; tableSha256: string; geometry: unknown; entryContext: unknown; frameBytes: number; stateBytes: number; tableBytes: number }; vm: { rows: number; sourceRows: number; instructions: number; terminals: unknown } }>;
        runResidentVM: (s: unknown, prepared: unknown) => Promise<{ terminal: string; exhausted: boolean; result: bigint; stateHex: string; returned?: bigint }>;
      };

      await verifyWorkerCode(s);
      detail["workerCodeVerified"] = true;
      const mask = await affinity.available(s);
      detail["cores"] = `0x${mask.toString(16)}`;

      const base = s.base;
      const stateBase = base + 0x2200000;
      const tableBase = base + 0x220d000;
      const tableLimit = base + 0x2230000;
      const program = buildTinyResidentProgram({ sdk: Number(live["sdk"]), code, stateBase, stateWord: STATE_WORD, resultWord: RESULT_WORD });
      const prepared = await synchronous.prepareResidentVM(s, { program, stateBase, tableBase, tableLimit, verify: true }, `stage-resident-core-${Date.now()}`);
      for (const key of ["frameSha256", "stateSha256", "tableSha256"] as const) {
        if (!/^[0-9a-f]{64}$/.test(prepared.core[key])) throw new Error(`missing resident core ${key}`);
      }
      detail["core"] = prepared.core;
      detail["program"] = prepared.vm;
      detail["expected"] = { terminal: "success", result: RESULT_WORD.toString(), stateWord: STATE_WORD.toString() };

      const runs: Array<Record<string, unknown>> = [];
      for (let index = 0; index < repeat; index++) {
        const runStarted = Date.now();
        const out = await synchronous.runResidentVM(s, prepared);
        const runMs = Date.now() - runStarted;
        const stateBytes = Buffer.from(out.stateHex, "hex");
        const stateWord = stateBytes.length >= 8 ? stateBytes.readBigUInt64LE(0) : null;
        runs.push({ run: index + 1, terminal: out.terminal, exhausted: out.exhausted, result: out.result.toString(), stateWord: stateWord === null ? null : stateWord.toString(), runMs });
        if (out.terminal !== "success") throw new Error(`resident-core run ${index + 1}: terminal ${out.terminal} != success`);
        if (out.result !== RESULT_WORD) throw new Error(`resident-core run ${index + 1}: result 0x${out.result.toString(16)} != expected 0x${RESULT_WORD.toString(16)}`);
        if (stateWord !== STATE_WORD) throw new Error(`resident-core run ${index + 1}: state word does not match expected`);
      }
      detail["runs"] = runs;
      detail["repeat"] = repeat;
      return true;
    },
    sessionCleanupCheck,
  );
}
