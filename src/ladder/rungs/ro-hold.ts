/**
 * R1 — ro-hold: acquire Stage 2 and keep it.
 *
 * This rung PASSes the moment `ro-hold.json` is published; the holder then
 * stays up for the rest of the ladder. How it finally let go is not known
 * until the ladder ends, so `runLadder` folds the shutdown record back into
 * this result (`finishRoHoldResult`).
 */
import { trace } from "../../log.ts";
import { RoHolder, type AcquireProgress } from "../ro/holder.ts";
import { errorText } from "../ro/support.ts";
import type { RoShutdown } from "../ro/state.ts";
import type { RungContext, RungResult } from "../types.ts";

export async function runRoHold(ctx: RungContext): Promise<RungResult> {
  const started = Date.now();
  const detail: Record<string, unknown> = {};
  // Filled in as the acquisition retries, so an exhausted hold still reports every attempt.
  const progress: AcquireProgress = { attempts: [] };
  detail["stage2Attempts"] = progress.attempts;
  trace({ rec: "rung-start", stage: "ro-hold" });
  try {
    if (!ctx.ro) throw new Error("ro-hold needs a ladder context with RO options (contextFromRunFolder({ ro: … }))");
    if (ctx.ro.holder) throw new Error("a Stage-2 holder is already live in this run; ro-hold cannot acquire twice");

    const { holder, startMs } = await RoHolder.acquire(ctx, progress);
    ctx.ro.holder = holder;
    detail["holdFile"] = holder.hold.file;
    detail["hold"] = holder.hold;
    detail["proof"] = holder.hold.proof;
    detail["report"] = holder.hold.report;
    console.log(`RO-HOLD READY ${holder.hold.file}`);
    // The acquisition is over here, but the holder idles until the ladder ends, so this rung's
    // own `rung-end` fires at teardown — minutes later, with no duration. Record the acquisition
    // itself: it is the longest and most variable step of a run, and the attempt count is what
    // says whether a slow run was slow or merely interrupted.
    trace({
      rec: "rung-end",
      stage: "ro-hold",
      verdict: "PASS",
      ms: Date.now() - started,
      attempts: progress.attempts.length,
      interference: progress.attempts.filter((a) => (a as { status?: string }).status === "interference").length,
    });

    return {
      stage: "ro-hold",
      passed: true,
      verdict: "PASS",
      detail,
      timing: { startMs, totalMs: Date.now() - started },
      threadsRetained: false,
      cleanup: { called: false, owner: "ro-hold", reason: "holder idles until the ladder finishes" },
      error: null,
    };
  } catch (rawError) {
    const error = errorText(rawError);
    if (progress.exhausted) detail["stage2Exhausted"] = true;
    trace({ rec: "rung-end", stage: "ro-hold", verdict: "FAIL", ms: Date.now() - started, exhausted: progress.exhausted === true, error });
    return { stage: "ro-hold", passed: false, verdict: "FAIL", detail, timing: { totalMs: Date.now() - started }, threadsRetained: false, cleanup: {}, error };
  }
}

/** Folds the holder's shutdown into the `ro-hold` result: it only really passed if the acquisition came back clean. */
export function finishRoHoldResult(result: RungResult, shutdown: RoShutdown): RungResult {
  const detail = { ...result.detail, shutdown, shutdownFile: shutdown.file ?? null, cleanedUp: shutdown.cleanedUp };
  const cleanup = { called: true, owner: "ro-hold", cleanedUp: shutdown.cleanedUp, abandoned: shutdown.abandoned === true, rebootRequired: shutdown.rebootRequired === true };
  const error = shutdown.cleanedUp ? result.error : `${result.error ? `${result.error}; ` : ""}RO holder did not clean up${shutdown.error ? `: ${shutdown.error}` : shutdown.reason ? `: ${shutdown.reason}` : ""}`;
  const passed = result.passed && shutdown.cleanedUp && !error;
  // Not a second `rung-end` — the rung ended when the acquisition did. This is the holder being
  // retired at the end of the ladder, which is a different event and a different clock.
  trace({ rec: "holder-retired", stage: "ro-hold", verdict: passed ? "PASS" : "FAIL", cleanedUp: shutdown.cleanedUp, error });
  return { ...result, passed, verdict: passed ? "PASS" : "FAIL", detail, cleanup, error };
}
