/**
 * The shape every RO client rung (R2–R11) shares:
 * load `ro-hold.json`, connect to the holder's controller, run one engine
 * step, and — this is the part that matters — fail *closed* at the reboot
 * boundary.
 *
 * None of these rungs ever cleans up: the acquisition belongs to the holder,
 * so `cleanup.called` is false by design and names its owner.
 * At or after `ro-fs-bootstrap` a failure records `rebootRequired`, prints the
 * cue and writes `ro-reboot-required.json`, which is what later stops the
 * holder from retiring. `test/ladder/ro-ladder.test.ts` is the negative
 * control for that rule.
 */
import { trace } from "../../log.ts";
import type { RungContext, RungName, RungResult } from "../types.ts";
import type { RoHold } from "./state.ts";
import { connectRoHoldMemory, errorText, loadRoHold, RO_REBOOT_BOUNDARY_RUNGS, RO_REBOOT_LINE, writeRebootMarker, type RoMemory } from "./support.ts";

/** What a rung body fills in; `threadsRetained` is the one thing it may flip. */
export interface RoRungBuild {
  readonly detail: Record<string, unknown>;
  readonly timing: Record<string, number>;
  threadsRetained: boolean;
}

export interface RoClientArgs {
  readonly ctx: RungContext;
  readonly hold: RoHold;
  readonly memory: RoMemory;
  readonly build: RoRungBuild;
}

export interface RoHoldOnlyArgs {
  readonly ctx: RungContext;
  readonly hold: RoHold;
  readonly build: RoRungBuild;
}

async function runRoClient(ctx: RungContext, stage: RungName, connect: boolean, body: (hold: RoHold, memory: RoMemory | null, build: RoRungBuild) => Promise<void>): Promise<RungResult> {
  const started = Date.now();
  const rebootBoundary = RO_REBOOT_BOUNDARY_RUNGS.has(stage);
  const build: RoRungBuild = { detail: { rebootBoundary }, timing: {}, threadsRetained: false };
  let cleanup: Record<string, unknown> = { called: false, owner: "ro-hold", reason: "acquisition is owned by the ro-hold holder" };

  trace({ rec: "rung-start", stage, rebootBoundary });
  try {
    const hold = loadRoHold(ctx);
    build.detail["hold"] = { file: hold.file, session: hold.session, report: hold.report, socketPath: hold.socketPath, supervisorReport: hold.supervisorReport, proof: hold.proof };
    // R2 installs through the holder's own request path first: socket-mode
    // connect() requires report.retainedMemory.ready, which only flips once
    // install.main promotes (fs-memory.cjs:154-159, install.cjs:73-82).
    const memory = connect ? await connectRoHoldMemory(ctx, hold) : null;
    await body(hold, memory, build);
    trace({ rec: "rung-end", stage, verdict: "PASS", ms: Date.now() - started });
    return { stage, passed: true, verdict: "PASS", detail: build.detail, timing: { ...build.timing, totalMs: Date.now() - started }, threadsRetained: build.threadsRetained, cleanup, error: null };
  } catch (rawError) {
    const error = errorText(rawError);
    if (rebootBoundary) {
      build.detail["rebootRequired"] = true;
      cleanup = { ...cleanup, called: false, cleanedUp: false, rebootRequired: true, reason: "root-native-* point of no return: acquisition cannot be retired cleanly" };
      if (!build.threadsRetained) console.log(RO_REBOOT_LINE);
      try {
        build.detail["rebootMarker"] = writeRebootMarker(ctx, stage, error);
      } catch (markerError) {
        trace({ rec: "ro-reboot-marker-failed", stage, error: errorText(markerError) });
      }
    }
    trace({ rec: "rung-end", stage, verdict: "FAIL", ms: Date.now() - started, rebootRequired: rebootBoundary, error });
    return { stage, passed: false, verdict: "FAIL", detail: build.detail, timing: { ...build.timing, totalMs: Date.now() - started }, threadsRetained: build.threadsRetained, cleanup, error };
  }
}

/** A client rung that talks to the held controller. */
export function runRoClientRung(ctx: RungContext, stage: RungName, body: (args: RoClientArgs) => Promise<void>): Promise<RungResult> {
  return runRoClient(ctx, stage, true, (hold, memory, build) => body({ ctx, hold, memory: memory as RoMemory, build }));
}

/** `ro-retained` only: it must promote the endpoint *before* a socket connect can succeed, so it connects itself. */
export function runRoHoldOnlyRung(ctx: RungContext, stage: RungName, body: (args: RoHoldOnlyArgs) => Promise<void>): Promise<RungResult> {
  return runRoClient(ctx, stage, false, (hold, _memory, build) => body({ ctx, hold, build }));
}
