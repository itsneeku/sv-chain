/**
 * Rung 6 — stage2: the full placement wave, with its bounded retry loop for
 * allocator interference.
 *
 * The retry loop keys on `error.acquisitionCleanedUp`, never on
 * `error.stage2AllocatorInterference` — a property that, in the original
 * two-process design, did not survive the subprocess boundary the error was
 * thrown across, which once cost a live run. Here there is no such boundary
 * — `acquire.ts` throws a real JS object and this file reads it directly —
 * but the contract is kept exactly as proven rather than "simplified" now
 * that it would technically still work either way.
 */
import { readFileSync } from "node:fs";
import { ensureMountsJson } from "../mounts.ts";
import type { RungContext, RungResult } from "../types.ts";

const STAGE2_ATTEMPT_LIMIT = 10;

interface AllocatorInterference {
  readonly stage?: string;
  readonly expectedFree?: number;
  readonly observedFree?: number;
  readonly intervalLowWater?: number;
  readonly polls?: number;
  readonly action?: string;
}

interface AcquisitionError extends Error {
  acquisitionCleanedUp?: boolean;
  acquisitionState?: { allocatorInterference?: AllocatorInterference } | Record<string, unknown>;
  acquisitionReport?: string;
}

interface Stage2CleanupReport {
  readonly cleanedUp?: boolean;
  readonly cleanupError?: string | null;
  readonly placementUncertain?: boolean;
  readonly retained?: { threads?: readonly unknown[] };
  readonly completed?: boolean;
}

interface Stage2Cleanup {
  readonly cleanedUp: boolean;
  readonly cleanupError: string | null;
  readonly placementUncertain: boolean;
  readonly threads: readonly string[];
  readonly completed: boolean;
}

function stage2CleanupFromReport(report: Stage2CleanupReport | null | undefined): Stage2Cleanup {
  return {
    cleanedUp: report?.cleanedUp === true,
    cleanupError: report?.cleanupError || null,
    placementUncertain: report?.placementUncertain === true,
    threads: (report?.retained?.threads ?? []).map(String),
    completed: report?.completed === true,
  };
}

function readJsonSafe(file: string): Stage2CleanupReport | null {
  try {
    return JSON.parse(readFileSync(file, "utf8")) as Stage2CleanupReport;
  } catch {
    return null;
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export async function runStage2(ctx: RungContext): Promise<RungResult> {
  const started = Date.now();
  const detail: Record<string, unknown> = { stage2Attempts: [] as unknown[] };
  const attempts = detail["stage2Attempts"] as unknown[];
  let cleanup: Record<string, unknown> = {};
  let threadsRetained = false;
  let error: string | null = null;
  let acquired: { proof?: unknown; report?: unknown; retire: () => Promise<{ cleanedUp: boolean; report: string }> } | null = null;
  let retireAttempted = false;

  try {
    const mounts = await ensureMountsJson(ctx);
    const acquire = ctx.requireRun("./switch2/acquire.cjs") as { start: (options: { mounts: unknown }) => Promise<typeof acquired> };

    for (let attempt = 1; attempt <= STAGE2_ATTEMPT_LIMIT; attempt++) {
      try {
        acquired = await acquire.start({ mounts });
        attempts.push({ attempt, status: "acquired" });
        break;
      } catch (rawError) {
        const err = rawError as AcquisitionError;
        // Terminal: a failure that did NOT clean up is not retried.
        if (!err || err.acquisitionCleanedUp !== true) throw err;
        const evi = (err.acquisitionState as { allocatorInterference?: AllocatorInterference } | undefined)?.allocatorInterference ?? null;
        const expectedFree = evi?.expectedFree ?? null;
        const observedFree = evi?.observedFree ?? null;
        const delta = observedFree != null && expectedFree != null ? observedFree - expectedFree : null;
        attempts.push({ attempt, status: "interference", stage: evi?.stage ?? null, expectedFree, observedFree, delta, intervalLowWater: evi?.intervalLowWater ?? null, polls: evi?.polls ?? null, action: evi?.action ?? null, failure: err.message });
        if (attempt === STAGE2_ATTEMPT_LIMIT) {
          detail["stage2Exhausted"] = true;
          throw err;
        }
      }
    }
    if (!acquired) throw new Error("internal: stage2 acquire loop exited without acquiring or throwing");
    detail["proof"] = acquired.proof ?? null;
    detail["report"] = acquired.report ?? null;
    if (!acquired.proof) throw new Error("Stage-2 acquisition returned no proof");

    let retired;
    retireAttempted = true;
    retired = await acquired.retire();
    if (!retired || retired.cleanedUp !== true) throw new Error("Stage-2 retire did not report cleanedUp:true");
    detail["cleanedUp"] = retired.cleanedUp;
    detail["report"] = retired.report || detail["report"];
    const finalReport = JSON.parse(readFileSync(retired.report, "utf8")) as Stage2CleanupReport;
    const stage2Cleanup = stage2CleanupFromReport(finalReport);
    cleanup = { called: true, ...stage2Cleanup };
    threadsRetained = stage2Cleanup.threads.length > 0;
    detail["final"] = stage2Cleanup;
    if (threadsRetained) throw new Error(`Stage-2 retained threads: ${stage2Cleanup.threads.join(",")}`);
    if (!stage2Cleanup.cleanedUp) throw new Error("Stage-2 final report did not clean up");
    if (stage2Cleanup.cleanupError) throw new Error(`Stage-2 cleanup error: ${stage2Cleanup.cleanupError}`);
    if (stage2Cleanup.placementUncertain) throw new Error("Stage-2 placement state is uncertain");

    return { stage: "stage2", passed: true, verdict: "PASS", detail, timing: { totalMs: Date.now() - started }, threadsRetained: false, cleanup, error: null };
  } catch (rawError) {
    const err = rawError as AcquisitionError;
    let state: Stage2CleanupReport | null = (err?.acquisitionState as Stage2CleanupReport | undefined) ?? null;
    if (!state && err?.acquisitionReport) state = readJsonSafe(err.acquisitionReport);
    const stage2Cleanup = stage2CleanupFromReport(state);
    cleanup = { called: retireAttempted, ...stage2Cleanup };
    detail["final"] = stage2Cleanup;
    if (err?.acquisitionReport) detail["report"] = err.acquisitionReport;
    if (stage2Cleanup.threads.length > 0) threadsRetained = true;
    error = errorText(rawError);
    return { stage: "stage2", passed: false, verdict: "FAIL", detail, timing: { totalMs: Date.now() - started }, threadsRetained, cleanup, error };
  }
}
