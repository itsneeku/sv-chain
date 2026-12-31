/**
 * R2 — ro-retained: redeem the deferred Stage-2 proof. The
 * retained-promotion graph turns the one-shot 16 KiB window into a stable
 * read/write channel into fsp-srv.
 *
 * The engine's order (`pipeline.cjs:193-199`) is install first, over the holder's
 * own request path, *then* connect over the socket: socket-mode `connect()`
 * requires `report.retainedMemory.ready`, which only flips once `install.main`
 * has promoted.
 *
 * This is also where the first live-measured unknown lands: which fsp-srv
 * allocator layout the console has (`variant-a` or `variant-b`). The rung
 * records the profile and refuses anything else — it is never guessed.
 */
import { resolve } from "node:path";
import { deadline, trace } from "../../log.ts";
import { runRoHoldOnlyRung } from "../ro/client.ts";
import { interferenceAttemptField } from "../ro/holder.ts";
import { check, connectRoHoldMemory, controllerRequest, errorText, readHoldReport, type RoAllocatorLayout, type RoHold } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

/** `bootstrap.cjs` clears pending state before throwing on pre-wave allocator interference, so a replay-safe failure is retried in place. */
const RO_RETAINED_RETRIES = 4;
/** One `install.main` attempt. `serve_qualify_live.py`'s own per-rung default was 300 s; this only names a hang. */
const RETAINED_INSTALL_MS = 10 * 60_000;

/**
 * The controller socket collapses errors to their message (`endpoint.cjs`
 * drops object fields), so the replay-safe class arrives as plain text. Only
 * `stabilizeReservation`'s message is reachable through `install.main`:
 * `bootstrap.cjs` calls it *before* `fusedWorker.prepare` and before setting
 * `state.pending`, so the controller stays serving and a fresh
 * `retained-bootstrap-fused` is safe. The other messages are listed because
 * they reach us through the in-process path; anything not listed may have
 * mutated console state and is never retried.
 */
export const RETAINED_REPLAY_SAFE_MESSAGES: readonly string[] = [
  "Stage-2 allocator baseline did not return within its bounded wait",
  "Stage-2 allocator baseline query failed before any race wave",
  "Allocator interference failed a placement check before the malformed copy",
  "Allocator state changed after a proven pre-copy field-copy abort",
  "Allocator state changed while rebuilding after a proven pre-copy field-copy abort",
  "Allocator activity interrupted target-selection reservation rebuild",
  "Fused retained discovery rejected its heap view and restored the original mapping",
  "Reservation baseline did not become quiescent",
];

interface RetainedError extends Error {
  acquisitionCleanedUp?: boolean;
  stage2PreWaveSafe?: boolean;
  retained?: boolean;
  retainedTransactionRestored?: boolean;
  stage2AllocatorInterference?: Record<string, unknown>;
}

export function isRetainedReplaySafeError(error: unknown): boolean {
  if (!error) return false;
  const err = error as RetainedError;
  if (err.acquisitionCleanedUp === true || err.stage2PreWaveSafe === true || err.retained === true || err.retainedTransactionRestored === true) return true;
  const message = typeof err.message === "string" ? err.message : String(error);
  return RETAINED_REPLAY_SAFE_MESSAGES.some((text) => message.includes(text));
}

interface Installed {
  readonly resumed?: boolean;
  readonly allocatorLayout?: RoAllocatorLayout;
  readonly installation?: {
    readonly file?: string;
    readonly info?: { ready?: boolean; steadyStateReliable?: boolean; requiresCorruption?: boolean };
    readonly installation?: { strategy?: string; finished?: string; checks?: readonly unknown[] };
  };
}

interface RetainedInfo {
  readonly ready?: boolean;
  readonly steadyStateReliable?: boolean;
  readonly requiresCorruption?: boolean;
  readonly session?: string;
  readonly report?: string;
  readonly corruptionCount?: number;
}

function attemptRecord(attempt: number, error: unknown, hold: RoHold, elapsedMs: number, replaySafe: boolean): Record<string, unknown> {
  let state: Record<string, unknown> | null = null;
  try {
    state = readHoldReport(hold) as unknown as Record<string, unknown>;
  } catch {
    state = null;
  }
  const err = error as RetainedError;
  const evi = err?.stage2AllocatorInterference ?? (replaySafe && state ? (state["allocatorInterference"] as Record<string, unknown> | undefined) : undefined) ?? null;
  const expectedFree = (evi?.["expectedFree"] as number | undefined) ?? null;
  const observedFree = (evi?.["observedFree"] as number | undefined) ?? null;
  return {
    attempt,
    status: replaySafe ? "interference" : "non-replay-safe",
    stage: evi?.["stage"] ?? null,
    expectedFree,
    observedFree,
    delta: observedFree !== null && expectedFree !== null ? observedFree - expectedFree : null,
    intervalLowWater: evi?.["intervalLowWater"] ?? null,
    polls: evi?.["polls"] ?? null,
    action: evi?.["action"] ?? null,
    expectedLowWater: interferenceAttemptField(evi, state, "expectedLowWater"),
    page: interferenceAttemptField(evi, state, "page"),
    ms: elapsedMs,
    failure: err?.message ? err.message : errorText(error),
  };
}

export function runRoRetained(ctx: RungContext): Promise<RungResult> {
  return runRoHoldOnlyRung(ctx, "ro-retained", async ({ hold, build }) => {
    const install = ctx.requireRun("./switch2/retained/install.cjs") as { main: (supervisorReport: string) => Promise<Installed> };
    const before = readHoldReport(hold);
    const alreadyPromoted = before.retainedMemory?.ready === true;
    const attempts: unknown[] = [];
    build.detail["retainedAttempts"] = attempts;
    let installed: Installed | null = null;

    if (!alreadyPromoted) {
      for (let attempt = 1; attempt <= RO_RETAINED_RETRIES; attempt++) {
        const attemptStarted = Date.now();
        try {
          installed = await deadline(install.main(hold.supervisorReport), RETAINED_INSTALL_MS, `ro-retained: retained promotion attempt ${attempt}`);
          attempts.push({ attempt, status: "installed", ms: Date.now() - attemptStarted });
          break;
        } catch (error) {
          const replaySafe = isRetainedReplaySafeError(error);
          const record = attemptRecord(attempt, error, hold, Date.now() - attemptStarted, replaySafe);
          attempts.push(record);
          trace({ rec: "ro-retained-attempt", ...record });
          if (!replaySafe || attempt === RO_RETAINED_RETRIES) {
            if (replaySafe) build.detail["retainedExhausted"] = true;
            throw error;
          }
        }
      }
      if (installed?.resumed !== true) {
        const info = installed?.installation?.info;
        check(
          info && info.ready === true && info.steadyStateReliable === true && info.requiresCorruption === false,
          `Retained endpoint did not qualify after promotion: ${JSON.stringify(info)}`,
        );
      }
    }

    const promoted = readHoldReport(hold);
    check(
      promoted.retainedMemory?.ready === true && promoted.retainedMemory.zeroCountVerified === true && !promoted.retainedMemory.pending,
      "Retained install did not mark the held report ready",
    );

    const memory = await connectRoHoldMemory(ctx, hold);
    const resumed = alreadyPromoted || installed?.resumed === true;
    const retainedInfo = await controllerRequest<RetainedInfo>(memory, { command: "retained-info" }, "ro-retained: retained-info");
    const fresh = readHoldReport(hold);
    check(
      retainedInfo.ready === true &&
        retainedInfo.steadyStateReliable === true &&
        retainedInfo.requiresCorruption === false &&
        retainedInfo.session === hold.session &&
        resolve(String(retainedInfo.report)) === memory.reportFile &&
        retainedInfo.corruptionCount === (fresh.cases ?? []).length,
      "retained-info did not confirm the promoted endpoint",
    );

    const allocatorLayout = installed?.allocatorLayout ?? fresh.retainedMemory?.allocatorLayout ?? null;
    check(
      allocatorLayout && ["variant-a", "variant-b"].includes(String(allocatorLayout.profile)) && Number.isSafeInteger(allocatorLayout.sdk) && Number.isSafeInteger(allocatorLayout.heapBase),
      `Allocator layout profile was not matched: ${JSON.stringify(allocatorLayout)}`,
    );

    build.detail["resumed"] = resumed;
    build.detail["allocatorLayout"] = allocatorLayout;
    build.detail["info"] = retainedInfo;
    build.detail["installFile"] = resumed ? null : (installed?.installation?.file ?? null);
    build.detail["installation"] = resumed
      ? null
      : { strategy: installed?.installation?.installation?.strategy ?? null, finished: installed?.installation?.installation?.finished ?? null, checks: installed?.installation?.installation?.checks ?? [] };
    const finished = resumed ? null : installed?.installation?.installation?.finished;
    console.log(
      `ro-retained: allocatorLayout=${allocatorLayout.profile} sdk=0x${Number(allocatorLayout.sdk).toString(16)} heapBase=0x${Number(allocatorLayout.heapBase).toString(16)}` +
        ` resumed=${resumed} ready=${retainedInfo.ready} steadyStateReliable=${retainedInfo.steadyStateReliable} requiresCorruption=${retainedInfo.requiresCorruption}` +
        (finished ? ` finished=${finished}` : ""),
    );
  });
}
