/**
 * R9 — ro-activate: confirm both PIDs identify as the `ro` module, terminate
 * the original so the replacement owns `ldr:ro`, prove the Loader session
 * went back to its idle receive, then release the donor package.
 *
 * Two variants, mirroring the engine's `pipeline.cjs`:
 *  - `ready` (kaiHEN frontend): handoff, then the `ldr:ro` ready check, and
 *    the donor's `main` must still hash to the image we staged.
 *  - `probe`: the stronger proof — the new process answers two nonce
 *    challenges attributed by kernel PID — then handoff.
 *
 * The package release at the end is not optional: it closes the donor session
 * and deletes `/kaihen/bin/ro/exefs.nsp`, and it is what makes the held
 * acquisition retire-safe again.
 */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { deadline } from "../../log.ts";
import { runRoClientRung } from "../ro/client.ts";
import { check, controllerRequest, hashFile, isFileSync, readHoldReport, readJsonFile, resolveRoImage, resolveRoVariant, type RoMemory } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

const ACTIVATE_MS = 5 * 60_000;

interface Activation {
  readonly file: string;
  readonly pid?: number;
  readonly originalPid?: number;
  readonly workerJoined?: boolean;
  readonly serviceManager?: number;
}
interface Handoff { readonly file?: string; readonly session?: string; readonly fsReady?: boolean; readonly workerJoined?: boolean; readonly loader?: unknown }
interface Probe { readonly file?: string; readonly verified?: boolean; readonly pid?: number; readonly challenges?: unknown }
interface Released { readonly cleanedUp?: boolean; readonly package?: unknown; readonly files?: readonly unknown[]; readonly removed?: unknown }

interface Runtime {
  activate(launchFile: string, memory: RoMemory): Promise<Activation>;
  handoff(memory: RoMemory, activation: Activation): Promise<Handoff>;
  probe(pid: number | undefined, memory: RoMemory, serviceManager: number | undefined): Promise<Probe>;
}

export function runRoActivate(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-activate", async ({ hold, memory, build }) => {
    const stateFile = join(ctx.runDir, "switch2", "ro", "driver-launch.json");
    check(existsSync(stateFile), "ro-launch has not run (missing driver-launch.json)");
    const launchState = readJsonFile<{ file?: string }>(stateFile);
    const launchFile = launchState.file;
    check(launchFile && isFileSync(launchFile), `RO launch proof file is missing: ${launchFile}`);

    const runtime = ctx.requireRun("./switch2/ro/runtime.cjs") as Runtime;
    const activation = await deadline(runtime.activate(launchFile, memory), ACTIVATE_MS, "ro-activate: activate the replacement");
    const variant = resolveRoVariant(ctx);
    build.detail["variant"] = variant;
    build.detail["activation"] = { file: activation.file, pid: activation.pid, originalPid: activation.originalPid, workerJoined: activation.workerJoined, serviceManager: activation.serviceManager };

    let handoff: Handoff;
    let probe: Probe | null = null;
    let ready: { ready?: boolean } | null = null;
    if (variant === "probe") {
      probe = await deadline(runtime.probe(activation.pid, memory, activation.serviceManager), ACTIVATE_MS, "ro-activate: probe the replacement process");
      check(probe && probe.verified === true, "RO probe did not verify");
      handoff = await deadline(runtime.handoff(memory, activation), ACTIVATE_MS, "ro-activate: hand the Loader session back");
      build.detail["ordering"] = "probe then handoff then package-release (pipeline.cjs:320-323, :336-340)";
    } else {
      handoff = await deadline(runtime.handoff(memory, activation), ACTIVATE_MS, "ro-activate: hand the Loader session back");
      ready = await (ctx.requireRun("./switch2/ro/ready.cjs") as { main: () => Promise<{ ready?: boolean }> }).main();
      check(ready && ready.ready === true, "RO frontend ready check failed");
      const report = readHoldReport(hold);
      const payloadFile = resolveRoImage(ctx);
      const donorMain = report.nativeRo?.donor?.files?.find((item) => item.name === "main");
      check(donorMain && donorMain.sha256 === hashFile(payloadFile), "RO frontend payload changed during launch");
      build.detail["ordering"] = "handoff then ready then package-release (pipeline.cjs:293-296, :309-313)";
    }
    check(handoff && handoff.workerJoined === true && handoff.fsReady === true, "RO handoff did not prove a restored Loader session");

    const released = await controllerRequest<Released>(memory, { command: "root-native-package-release" }, "ro-activate: release the donor package");
    check(released && released.cleanedUp === true, `RO package release did not clean up the donor: ${JSON.stringify(released)}`);

    build.detail["packageRelease"] = { command: "root-native-package-release", cleanedUp: released.cleanedUp === true, package: released.package ?? null, files: released.files ?? [], removed: released.removed ?? null };
    build.detail["probe"] = probe ? { file: probe.file, verified: probe.verified, pid: probe.pid, challenges: probe.challenges } : null;
    build.detail["ready"] = ready ? { ready: true } : null;
    build.detail["handoff"] = { file: handoff.file, session: handoff.session, fsReady: handoff.fsReady, workerJoined: handoff.workerJoined, loader: handoff.loader };
    console.log(
      `ro-activate: variant=${variant} pid=${activation.pid} originalPid=${activation.originalPid} handoff=${handoff.file}` +
        `${probe ? " probe=verified" : " ready=true"} workerJoined=${handoff.workerJoined} packageRelease=cleanedUp`,
    );
  });
}
