/**
 * R8 — ro-launch: the Loader race. One shot per boot. Two things make it
 * safe to fail:
 *
 *  - `launch-fast.cjs` writes its proof file *before* throwing, so a failure
 *    re-reads the newest proof to recover `restorationUnverified` /
 *    `wakeFailure` — the fields that mean a console worker may still be
 *    running and the gate may still be armed. Either one retains threads and
 *    demands a reboot, and no later rung may run.
 *  - a host timeout here must *assume* the gate worker and the PM sender
 *    survived, so it fails the same closed way rather than looking like a
 *    clean miss.
 *
 * Host round-trip time is not in the critical path: the gate's timing-critical
 * work is on-console and the engine polls it every 25 ms with its own 30 s
 * deadline. `proof.timings` is printed in full because that is the only
 * evidence of how close the race was.
 */
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { deadline, DeadlineExceeded } from "../../log.ts";
import { runRoClientRung } from "../ro/client.ts";
import { atomicWriteJson, check, errorText, isDirectorySync, readJsonSafe, RO_RESTORATION_UNVERIFIED_LINE, type RoMemory } from "../ro/support.ts";
import type { RoRungBuild } from "../ro/client.ts";
import type { RungContext, RungResult } from "../types.ts";

/** The engine's own fast-gate deadline is 30 s (`launch-fast.cjs:76`); the uploads before it dominate. `serve_qualify_live.py`'s per-rung default was 300 s. */
const LAUNCH_MS = 5 * 60_000;

interface Launch {
  readonly file: string;
  readonly pid?: number | null;
  readonly imageAccepted?: boolean;
  readonly restored?: boolean;
  readonly swapped?: boolean;
  readonly failedLaunchRollback?: boolean;
  readonly restorationUnverified?: unknown;
  readonly wakeFailure?: unknown;
  readonly unmodifiedProcessCleanup?: unknown;
  readonly timings?: Record<string, unknown>;
  readonly parkTiming?: unknown;
  readonly arming?: unknown;
  readonly pm?: unknown;
  readonly worker?: { kind?: unknown; thread?: unknown; states?: unknown; frameBytes?: unknown; packetBytes?: unknown };
  readonly completion?: { terminal?: unknown; failure?: unknown; exhausted?: unknown; fastGate?: unknown };
}

/** `launch-fast.cjs` names its proof `<session>-fast-launch-<stamp>.json`; on a throw we only have the newest one to go on. */
function latestLaunchProofFile(ctx: RungContext): string | null {
  const directory = join(ctx.runDir, "switch2", "ro");
  if (!isDirectorySync(directory)) return null;
  let newest: string | null = null;
  let newestMtime = -Infinity;
  for (const name of readdirSync(directory)) {
    if (!/-fast-launch-.*\.json$/.test(name)) continue;
    const file = join(directory, name);
    try {
      const stat = statSync(file);
      if (!stat.isFile() || stat.mtimeMs <= newestMtime) continue;
      newestMtime = stat.mtimeMs;
      newest = file;
    } catch {
      // A proof being written as we look is not a reason to lose the others.
    }
  }
  return newest;
}

function failClosedOnPinnedThreads(build: RoRungBuild): void {
  build.threadsRetained = true;
  build.detail["rebootRequired"] = true;
  console.log(RO_RESTORATION_UNVERIFIED_LINE);
}

export function runRoLaunch(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-launch", async ({ memory, build }) => {
    const launchFast = ctx.requireRun("./switch2/ro/launch-fast.cjs") as { main: (memory: RoMemory, artifacts: null) => Promise<Launch> };
    let launch: Launch;
    try {
      launch = await deadline(launchFast.main(memory, null), LAUNCH_MS, "ro-launch: fast Loader gate");
    } catch (error) {
      if (error instanceof DeadlineExceeded) {
        // The gate worker and the PM sender are console-side: a host timeout
        // cannot tell whether they stopped, so assume they did not.
        failClosedOnPinnedThreads(build);
        throw error;
      }
      const proofFile = latestLaunchProofFile(ctx);
      const proof = proofFile ? readJsonSafe<{ restorationUnverified?: unknown; wakeFailure?: unknown }>(proofFile) : null;
      const restorationUnverified = proof?.restorationUnverified ?? null;
      const wakeFailure = proof?.wakeFailure ?? null;
      if (restorationUnverified || wakeFailure) {
        build.detail["proofFile"] = proofFile;
        build.detail["restorationUnverified"] = restorationUnverified;
        build.detail["wakeFailure"] = wakeFailure;
        failClosedOnPinnedThreads(build);
        throw new Error(`Fast Loader gate restoration unverified: ${JSON.stringify({ restorationUnverified, wakeFailure })}; launch error: ${errorText(error)}`);
      }
      throw error;
    }

    const stateFile = join(ctx.runDir, "switch2", "ro", "driver-launch.json");
    atomicWriteJson(stateFile, { file: launch.file, pid: launch.pid ?? null, imageAccepted: Boolean(launch.imageAccepted), restored: Boolean(launch.restored), at: new Date().toISOString() });

    build.detail["file"] = launch.file;
    build.detail["proofFile"] = launch.file;
    build.detail["stateFile"] = stateFile;
    build.detail["timings"] = launch.timings ?? {};
    build.detail["parkTiming"] = launch.parkTiming ?? null;
    build.detail["arming"] = launch.arming ?? null;
    build.detail["pm"] = launch.pm ?? null;
    build.detail["worker"] = { kind: launch.worker?.kind, thread: launch.worker?.thread, states: launch.worker?.states, frameBytes: launch.worker?.frameBytes, packetBytes: launch.worker?.packetBytes };
    build.detail["pid"] = launch.pid ?? null;
    build.detail["imageAccepted"] = launch.imageAccepted === true;
    build.detail["restored"] = launch.restored === true;
    build.detail["swapped"] = launch.swapped === true;
    build.detail["failedLaunchRollback"] = launch.failedLaunchRollback === true;
    build.detail["restorationUnverified"] = launch.restorationUnverified ?? null;
    build.detail["wakeFailure"] = launch.wakeFailure ?? null;
    build.detail["unmodifiedProcessCleanup"] = launch.unmodifiedProcessCleanup ?? null;
    build.detail["completion"] = launch.completion ? { terminal: launch.completion.terminal, failure: launch.completion.failure, exhausted: launch.completion.exhausted, fastGate: launch.completion.fastGate ?? null } : null;

    console.log(`ro-launch: imageAccepted=${launch.imageAccepted} restored=${launch.restored} pid=${launch.pid} timings=${JSON.stringify(launch.timings)} parkTiming=${JSON.stringify(launch.parkTiming)}`);

    if (launch.restorationUnverified || launch.wakeFailure) failClosedOnPinnedThreads(build);
    check(launch.imageAccepted === true, "Fast Loader gate did not launch the replacement image");
    if (launch.restorationUnverified || launch.wakeFailure) {
      throw new Error(`Fast Loader gate restoration unverified: ${JSON.stringify({ restorationUnverified: launch.restorationUnverified, wakeFailure: launch.wakeFailure })}`);
    }
    check(launch.restored === true && launch.pid, "Fast Loader gate did not restore or return a pid");
  });
}
