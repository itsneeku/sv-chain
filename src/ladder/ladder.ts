/**
 * Rung orchestration: run named rungs in order against one run folder,
 * stopping at the first failure: later rungs depend on state earlier ones
 * wrote, e.g. `mounts.json`.
 *
 * Both ladders are here: the qualification ladder through `stage2`, and the
 * RO → kaiHEN ladder, `ro-preflight` … `hen-start`. The RO half differs in
 * one structural way — `ro-hold` acquires Stage 2 and *keeps* it, and the
 * rungs after it are clients of that one held acquisition. So
 * `runLadder` owns the holder's lifetime: it never retires between rungs, and
 * when the run ends — passed or failed — the holder decides whether the
 * acquisition can be retired cleanly or must be abandoned with a reboot.
 *
 * Two safety rules are enforced here rather than inside the rungs:
 *  - a rung that retained console threads stops the ladder, even though the
 *    rung itself "only" failed;
 *  - anything a local disk can answer — the kaiHEN release, the RO image —
 *    is checked before the first rung, because by R6 a mistake costs a reboot.
 */
import { runInspectMounts } from "./rungs/inspect-mounts.ts";
import { runSession } from "./rungs/session.ts";
import { runResidentCore } from "./rungs/resident-core.ts";
import { runWorkerPool } from "./rungs/worker-pool.ts";
import { runScratchPreflight } from "./rungs/scratch-preflight.ts";
import { runSaveSpace } from "./rungs/save-space.ts";
import { runSetupAccounting } from "./rungs/setup-accounting.ts";
import { runStage2 } from "./rungs/stage2.ts";
import { runRoPreflight } from "./rungs/ro-preflight.ts";
import { finishRoHoldResult, runRoHold } from "./rungs/ro-hold.ts";
import { runRoRetained } from "./rungs/ro-retained.ts";
import { runRoRoot } from "./rungs/ro-root.ts";
import { runRoFsBootstrap } from "./rungs/ro-fs-bootstrap.ts";
import { runRoBootstrapPre } from "./rungs/ro-bootstrap-pre.ts";
import { runRoPackage } from "./rungs/ro-package.ts";
import { runRoBind } from "./rungs/ro-bind.ts";
import { runRoLaunch } from "./rungs/ro-launch.ts";
import { runRoActivate } from "./rungs/ro-activate.ts";
import { runHenStage } from "./rungs/hen-stage.ts";
import { runHenStart } from "./rungs/hen-start.ts";
import { validateRoHostPreconditions } from "./ro/preconditions.ts";
import { newRoLadderState, type RoRunOptions } from "./ro/state.ts";
import type { RungContext, RungName, RungResult } from "./types.ts";
import type { RunFolder } from "./run-folder.ts";

const RUNG_BODIES: Readonly<Record<RungName, (ctx: RungContext) => Promise<RungResult>>> = {
  "inspect-mounts": runInspectMounts,
  session: runSession,
  "resident-core": (ctx) => runResidentCore(ctx),
  "worker-pool": runWorkerPool,
  "scratch-preflight": runScratchPreflight,
  "save-space": runSaveSpace,
  "setup-accounting": runSetupAccounting,
  stage2: runStage2,
  "ro-preflight": runRoPreflight,
  "ro-hold": runRoHold,
  "ro-retained": runRoRetained,
  "ro-root": runRoRoot,
  "ro-fs-bootstrap": runRoFsBootstrap,
  "ro-bootstrap-pre": runRoBootstrapPre,
  "ro-package": runRoPackage,
  "ro-bind": runRoBind,
  "ro-launch": runRoLaunch,
  "ro-activate": runRoActivate,
  "hen-stage": runHenStage,
  "hen-start": runHenStart,
};

/** What a rung is doing, for a caller that wants to show progress. `ms` is set only on `done`. */
export interface RungProgress {
  readonly stage: RungName;
  readonly index: number;
  readonly of: number;
  readonly event: "start" | "done";
  readonly verdict?: string;
  readonly ms?: number;
  readonly error?: string | null;
}

export interface LadderOptions {
  readonly sessionRoundtripBytes?: number;
  /**
   * Called as each rung starts and finishes. Without it a live run prints nothing between
   * standing up the worker and the final report — on a real run that is about a minute of
   * silence, most of it inside `ro-hold`, with no way to tell a slow acquisition from a hang.
   */
  readonly onRung?: (progress: RungProgress) => void;
  /** kaiHEN release, RO image and variant, and an external `ro-hold.json`. */
  readonly ro?: RoRunOptions;
}

/** Whether every rung in `names` ran and passed with no retained threads — the bar `runLadder` itself sets for `lastStage`, and what a caller holding the run folder uses to decide whether a failed run's folder should be kept. */
export function ladderSucceeded(names: readonly RungName[], results: readonly RungResult[]): boolean {
  return results.length === names.length && results.every((result) => result.passed && !result.threadsRetained);
}

export function contextFromRunFolder(runFolder: RunFolder, options: LadderOptions = {}): RungContext {
  return {
    runDir: runFolder.dir,
    requireRun: runFolder.requireRun,
    live: runFolder.live,
    ro: newRoLadderState(options.ro ?? {}),
    ...(options.sessionRoundtripBytes !== undefined ? { sessionRoundtripBytes: options.sessionRoundtripBytes } : {}),
  };
}

export async function runRung(name: RungName, ctx: RungContext): Promise<RungResult> {
  const body = RUNG_BODIES[name];
  if (!body) throw new Error(`unknown or unimplemented rung: ${name}`);
  return body(ctx);
}

/**
 * Runs `names` in order, stopping at the first FAIL — a later rung's state
 * (e.g. `mounts.json`, or the held acquisition) depends on an earlier one
 * having actually run. The holder, if `ro-hold` started one, is always shut
 * down last, even when a rung failed.
 */
export async function runLadder(names: readonly RungName[], runFolder: RunFolder, options: LadderOptions = {}): Promise<RungResult[]> {
  const ctx = contextFromRunFolder(runFolder, options);
  // `ctx.ro`, not `options.ro`: the state is where the image derived from `--hen-dir` lives. Check
  // the raw options instead and the gate validates the run folder's 4.7 KB probe payload while the
  // rungs go on to use the real image — so an image that is missing, unreadable or over
  // `MAX_RO_IMAGE_BYTES` passes every host check and dies inside `ro-package`, past the reboot
  // boundary.
  validateRoHostPreconditions(names, { runDir: ctx.runDir, ...ctx.ro });

  const results: RungResult[] = [];
  try {
    for (const [index, name] of names.entries()) {
      options.onRung?.({ stage: name, index, of: names.length, event: "start" });
      const started = Date.now();
      const result = await runRung(name, ctx);
      options.onRung?.({
        stage: name,
        index,
        of: names.length,
        event: "done",
        verdict: result.verdict,
        ms: result.timing?.totalMs ?? Date.now() - started,
        error: result.error,
      });
      results.push(result);
      if (!result.passed) break;
      // A rung that left console threads behind must not be followed by another.
      if (result.threadsRetained) break;
    }
    // `lastStage` is the *requested* ladder's final rung, and it is only set
    // when every requested rung passed — the same meaning
    // `serve_qualify_live.py` gave `ro-ladder-complete.json` (it wrote that
    // file only on an all-passed run). The holder's retire-safety rule reads
    // it, so a looser meaning here would let a console that stopped mid-RO
    // retire instead of rebooting.
    const completed = ladderSucceeded(names, results);
    if (completed && names.length > 0) ctx.ro!.lastStage = names[names.length - 1]!;
  } finally {
    const holder = ctx.ro?.holder;
    if (holder) {
      const shutdown = await holder.shutdown();
      const index = results.findIndex((result) => result.stage === "ro-hold");
      if (index >= 0) results[index] = finishRoHoldResult(results[index]!, shutdown);
    }
  }
  return results;
}
