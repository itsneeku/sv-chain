/**
 * R1's holder: acquires Stage 2 and then *keeps it*, with
 * the controller socket serving, for as long as the RO ladder runs.
 *
 * One deliberate change from the proven version: that one idled in its own
 * process until SIGTERM, because every rung was a separate invocation. Here
 * the ladder runs in one process, so "idle until the ladder finishes" is
 * `shutdown()` being called by `runLadder` after the last rung — the same
 * lifecycle, without a process to signal. `ro-hold.json` is still published
 * for anything outside this process.
 *
 * The decision at the end is the one that protects the console, so it is a
 * pure function (`decideShutdown`) with the report as its input:
 * **a held acquisition that ran any `root-native-*` command is only
 * retire-safe once the ladder reached `ro-activate`'s package release**.
 * Anything else abandons and asks for a reboot.
 */
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, resolve } from "node:path";
import { deadline, trace } from "../../log.ts";
import { ensureMountsJson } from "../mounts.ts";
import type { RungContext, RungName } from "../types.ts";
import type { RoHold, RoHolderHandle, RoShutdown } from "./state.ts";
import {
  atomicWriteJson, check, errorText, readJsonSafe, rebootMarkerPath, RO_REBOOT_LINE, RO_RETIRE_SAFE_STAGES,
  type RoHeldReport,
} from "./support.ts";

/**
 * B3/B3b re-take the transient pre-wave allocator samples, so the old
 * 60-attempt backstop is gone; 20 is a bounded safety margin.
 */
const RO_HOLD_ATTEMPT_LIMIT = 20;
/** One `acquire.start()` attempt. `serve_qualify_live.py`'s own default for `ro-hold` was 900 s. */
const ACQUIRE_ATTEMPT_MS = 900_000;
/** `acquire.cjs:116`'s retire waits up to 5 min for the probe tree's cleanup; this only names that wait. */
const RETIRE_MS = 6 * 60_000;

const REPORT_COPY_DIR = process.env["NS2_RO_HOLD_REPORT_DIR"]
  ? resolve(process.env["NS2_RO_HOLD_REPORT_DIR"])
  : fileURLToPath(new URL("../../../logs/", import.meta.url));

interface AcquisitionError extends Error {
  acquisitionCleanedUp?: boolean;
  acquisitionState?: { session?: string; allocatorInterference?: Record<string, unknown> } & Record<string, unknown>;
  acquisitionReport?: string;
}

interface Acquisition {
  readonly session: string;
  readonly report: string;
  readonly socketPath: string;
  readonly supervisorReport: string;
  readonly proof: { writeQualification?: string; proofTransport?: string };
  readonly reportState?: RoHeldReport;
  retire(): Promise<{ cleanedUp?: boolean; report?: string } | undefined>;
  abandon(): Promise<void>;
}

/**
 * `expectedLowWater`/`page` live on the interference evidence that
 * `stage2-placement.cjs` produces, but the reservation and persistent gates
 * name their low-water expectation differently, so the aliases are tried in
 * turn. Diagnostic only — it decides nothing, it records what a bounded
 * failure saw.
 */
const LOW_WATER_FIELD_ALIASES = ["expectedLowWater", "expectedIntervalLowWater", "expectedBeforeIntervalLowWater", "expectedHeldIntervalLowWater"] as const;

function findNestedObjectField(value: unknown, key: string, depth: number): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value) || depth <= 0) return null;
  const record = value as Record<string, unknown>;
  if (record[key] !== undefined && record[key] !== null) return record[key];
  for (const child of Object.values(record)) {
    if (child && typeof child === "object" && !Array.isArray(child)) {
      const found = findNestedObjectField(child, key, depth - 1);
      if (found !== null) return found;
    }
  }
  return null;
}

export function interferenceAttemptField(evi: Record<string, unknown> | null, state: Record<string, unknown> | null, key: string): unknown {
  const keys: readonly string[] = key === "expectedLowWater" ? LOW_WATER_FIELD_ALIASES : [key];
  const direct = (object: unknown, name: string): unknown => {
    if (!object || typeof object !== "object") return null;
    const value = (object as Record<string, unknown>)[name];
    return value !== undefined && value !== null ? value : null;
  };
  for (const name of keys) {
    const fromEvi = direct(evi, name);
    if (fromEvi !== null) return fromEvi;
    if (evi && typeof evi === "object") {
      const nested = findNestedObjectField(evi, name, 4);
      if (nested !== null) return nested;
    }
    const fromState = direct(state, name);
    if (fromState !== null) return fromState;
    if (state && typeof state === "object") {
      for (const containerKey of ["fenceEvidence", "fence", "evidence", "targetFence", "placementEvidence", "allocatorInterference"]) {
        const container = state[containerKey];
        if (!container || typeof container !== "object") continue;
        const found = direct(container, name);
        if (found !== null) return found;
        const nested = findNestedObjectField(container, name, 3);
        if (nested !== null) return nested;
      }
    }
  }
  return null;
}

/**
 * Mirrors `constructTargetFence`'s per-page low-water evidence onto the run trace.
 *
 * The engine already records it, but only into the run folder, through `session.cjs`'s
 * `record()` — which buffers up to 32 KB and is removed with the folder when a run succeeds.
 * The trace is the opposite: one `appendFile` per record and a handler on SIGINT, SIGTERM and
 * both unhandled-error paths, so what is written survives Ctrl-C and a crash. Evidence worth
 * keeping belongs here, not only there.
 *
 * Nine records an attempt, on success and failure alike. A page that passed is the measurement:
 * the pages that pass sit exactly on the prediction, and a failing one lands 224 bytes
 * (7 x 0x20) below it.
 */
function traceFencePages(source: unknown, attempt: number, outcome: "acquired" | "interference"): void {
  const placement = (source as { retained?: { placement?: { targetFenceEvidence?: unknown } } } | null)
    ?.retained?.placement?.targetFenceEvidence;
  if (!Array.isArray(placement)) return;
  for (const page of placement) {
    if (page && typeof page === "object") trace({ rec: "ro-hold-fence-page", attempt, outcome, ...(page as Record<string, unknown>) });
  }
}

function copyInterferenceReport(reportPath: string | undefined, attempt: number, session: unknown): string | null {
  if (!reportPath) return null;
  try {
    mkdirSync(REPORT_COPY_DIR, { recursive: true });
    const stamp = String(session || "unknown").replace(/[^A-Za-z0-9._-]/g, "_");
    const destination = join(REPORT_COPY_DIR, `ro_hold_reserved_gap_${stamp}_attempt${attempt}.json`);
    copyFileSync(reportPath, destination);
    return destination;
  } catch {
    return null;
  }
}

export interface ShutdownInputs {
  readonly report: RoHeldReport | null;
  readonly rebootMarkerPresent: boolean;
  readonly ladderComplete: boolean;
  readonly lastStage: RungName | null;
}

export type ShutdownPlan =
  | { readonly action: "already-clean" }
  | { readonly action: "retire" }
  | { readonly action: "abandon"; readonly reason: string };

/**
 * The retire-or-abandon rule, as one decision. Order matters: a reboot marker beats
 * everything, an already-cleaned report needs nothing, and a report that ran
 * `root-native-*` is retire-safe only once the ladder reached `ro-activate`.
 */
export function decideShutdown({ report, rebootMarkerPresent, ladderComplete, lastStage }: ShutdownInputs): ShutdownPlan {
  if (rebootMarkerPresent) return { action: "abandon", reason: "root-native-* failure at or after the point of no return" };
  const latest = report ?? {};
  if (latest.cleanedUp === true && !latest.cleanupError) return { action: "already-clean" };

  const roLifecycleComplete = !latest.nativeRo || (ladderComplete && lastStage !== null && RO_RETIRE_SAFE_STAGES.has(lastStage));
  if (latest.nativeRo && !roLifecycleComplete) {
    return {
      action: "abandon",
      reason: ladderComplete
        ? "root-native-* ran but the ladder stopped before ro-activate package-release; console mid-RO, refuse retire"
        : "root-native-* started without a completed ladder; refuse retire",
    };
  }

  const retained = latest.retainedMemory;
  const cleanToRetire =
    !latest.cleanupError &&
    !latest.placementUncertain &&
    !latest.replayUnsafe &&
    !latest.memoryControl?.pending &&
    !retained?.pending &&
    !(latest.nativeRo?.worker && latest.nativeRo.worker.joined !== true) &&
    !(retained?.promoted === true && (retained.ready !== true || retained.canonical !== true || retained.zeroCountVerified !== true));
  if (!cleanToRetire) return { action: "abandon", reason: "held acquisition report is not clean for retirement" };
  return { action: "retire" };
}

export interface AcquireResult {
  readonly holder: RoHolder;
  readonly startMs: number;
}

/** What `acquire` records as it goes, so an exhausted hold still reports every attempt it made. */
export interface AcquireProgress {
  readonly attempts: unknown[];
  exhausted?: boolean;
}

export class RoHolder implements RoHolderHandle {
  private shutdownResult: Promise<RoShutdown> | null = null;

  private readonly ctx: RungContext;
  private readonly acquired: Acquisition;
  readonly hold: RoHold;

  private constructor(ctx: RungContext, acquired: Acquisition, hold: RoHold) {
    this.ctx = ctx;
    this.acquired = acquired;
    this.hold = hold;
  }

  /**
   * Runs `acquire.start()` with its bounded retry loop and publishes
   * `ro-hold.json`. The acquisition stays held. `progress` is filled in as it
   * goes, so a hold that exhausts its attempts still reports each one — that
   * record is how the open `reservation-low-water` question gets answered.
   */
  static async acquire(ctx: RungContext, progress: AcquireProgress): Promise<AcquireResult> {
    const mounts = await ensureMountsJson(ctx);
    const acquire = ctx.requireRun("./switch2/acquire.cjs") as { start: (options: { mounts: unknown }) => Promise<Acquisition> };
    const attempts = progress.attempts;
    const startedAt = Date.now();
    let acquired: Acquisition | null = null;

    for (let attempt = 1; attempt <= RO_HOLD_ATTEMPT_LIMIT; attempt++) {
      const attemptStarted = Date.now();
      try {
        acquired = await deadline(acquire.start({ mounts }), ACQUIRE_ATTEMPT_MS, `ro-hold: Stage-2 acquisition attempt ${attempt}`);
        attempts.push({ attempt, status: "acquired" });
        // A clean acquisition copies no report and its folder is removed, so without this the
        // all-nine-pages-passed case — the baseline the failures are measured against — is lost.
        traceFencePages(readJsonSafe(acquired.report) ?? acquired.reportState, attempt, "acquired");
        break;
      } catch (rawError) {
        const error = rawError as AcquisitionError;
        // First, so a terminal failure still leaves its pages on the trace: that path copies no
        // report either.
        traceFencePages(error?.acquisitionState, attempt, "interference");
        // Terminal: a failure that did not clean up is never retried.
        if (!error || error.acquisitionCleanedUp !== true) throw error;
        const state = error.acquisitionState ?? null;
        const evi = (state?.allocatorInterference as Record<string, unknown> | undefined) ?? null;
        const expectedFree = (evi?.["expectedFree"] as number | undefined) ?? null;
        const observedFree = (evi?.["observedFree"] as number | undefined) ?? null;
        const record = {
          attempt,
          status: "interference",
          stage: evi?.["stage"] ?? null,
          expectedFree,
          observedFree,
          delta: observedFree != null && expectedFree != null ? observedFree - expectedFree : null,
          intervalLowWater: evi?.["intervalLowWater"] ?? null,
          polls: evi?.["polls"] ?? null,
          action: evi?.["action"] ?? null,
          expectedLowWater: interferenceAttemptField(evi, state, "expectedLowWater"),
          page: interferenceAttemptField(evi, state, "page"),
          ms: Date.now() - attemptStarted,
          reportCopy: copyInterferenceReport(error.acquisitionReport, attempt, state?.session),
          failure: error.message,
        };
        attempts.push(record);
        trace({ rec: "ro-hold-interference", ...record });
        if (attempt === RO_HOLD_ATTEMPT_LIMIT) {
          progress.exhausted = true;
          throw error;
        }
      }
    }
    check(acquired, "internal: ro-hold acquire loop exited without acquiring or throwing");
    check(acquired.proof, "Stage-2 acquisition returned no proof");

    // `verifyProof` already asserted qualification === 'deferred-fused-transaction'
    // and install.deferred === true internally; what it re-exports is
    // writeQualification + proofTransport, so those two *are* the deferred
    // fused handoff (ns2jb_stage.cjs:1829-1837).
    const proof = acquired.proof;
    check(
      proof.writeQualification === "retained-promotion" && proof.proofTransport === "fused-transaction-pending",
      `Stage-2 proof is not the deferred fused handoff: ${JSON.stringify(proof)}`,
    );

    const file = join(ctx.runDir, "switch2", "ro-hold.json");
    const hold: RoHold = {
      session: acquired.session,
      report: acquired.report,
      socketPath: acquired.socketPath,
      supervisorReport: acquired.supervisorReport,
      proof,
      pid: process.pid,
      file,
    };
    atomicWriteJson(file, hold);
    trace({ rec: "ro-hold-ready", session: hold.session, file, attempts: attempts.length });
    return { holder: new RoHolder(ctx, acquired, hold), startMs: Date.now() - startedAt };
  }

  /** Retires the acquisition, or abandons it and asks for a reboot. Idempotent: the first call's result is reused. */
  async shutdown(): Promise<RoShutdown> {
    this.shutdownResult ??= this.runShutdown();
    return this.shutdownResult;
  }

  private async runShutdown(): Promise<RoShutdown> {
    const lastStage = this.ctx.ro?.lastStage ?? null;
    const ladderComplete = lastStage !== null;
    const report = readJsonSafe<RoHeldReport>(this.acquired.report) ?? this.acquired.reportState ?? null;
    const plan = decideShutdown({ report, rebootMarkerPresent: existsSync(rebootMarkerPath(this.ctx)), ladderComplete, lastStage });

    let shutdown: RoShutdown;
    if (plan.action === "already-clean") {
      shutdown = { retired: true, cleanedUp: true, alreadyCleanedUp: true, ladderComplete, lastStage };
    } else if (plan.action === "abandon") {
      await this.abandonQuietly();
      shutdown = { retired: false, cleanedUp: false, abandoned: true, rebootRequired: true, ladderComplete, lastStage, reason: plan.reason };
    } else {
      try {
        const retired = await deadline(this.acquired.retire(), RETIRE_MS, "ro-hold: retire the held acquisition");
        shutdown = { retired: true, cleanedUp: retired?.cleanedUp === true, report: retired?.report ?? null, ladderComplete, lastStage };
      } catch (error) {
        await this.abandonQuietly();
        shutdown = { retired: false, cleanedUp: false, abandoned: true, rebootRequired: true, ladderComplete, lastStage, error: errorText(error) };
      }
    }

    const shutdownFile = join(this.ctx.runDir, "switch2", "ro-hold-shutdown.json");
    const recorded: RoShutdown = { ...shutdown, file: shutdownFile };
    atomicWriteJson(shutdownFile, { ...shutdown, at: new Date().toISOString(), pid: process.pid });
    trace({ rec: "ro-hold-shutdown", ...recorded });
    if (shutdown.rebootRequired) console.log(RO_REBOOT_LINE);
    return recorded;
  }

  private async abandonQuietly(): Promise<void> {
    try {
      await this.acquired.abandon();
    } catch (error) {
      trace({ rec: "ro-hold-abandon-failed", error: errorText(error) });
    }
  }
}
