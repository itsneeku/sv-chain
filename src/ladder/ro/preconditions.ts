/**
 * Host-only checks that run *before* the holder acquires anything, plus the
 * stage-ordering rule.
 *
 * The point is placement, not cleverness: a missing kaiHEN directory or an
 * oversized RO image is a local mistake, and finding it at R6 or R10 costs a
 * console reboot, because by then the ladder is past the `root-native-*`
 * boundary. All of it is knowable from disk, so all of it
 * happens first.
 */
import { statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { RungName } from "../types.ts";
import type { RoRunOptions } from "./state.ts";
import { check, isFileSync, RO_CLIENT_RUNGS, validateHenRelease } from "./support.ts";

/** `ro/package.cjs:41` refuses a package entry over 0x40000 B. */
const MAX_RO_IMAGE_BYTES = 0x40000;

export interface PreconditionContext extends RoRunOptions {
  /** The run folder, for the engine's default RO payload path. */
  readonly runDir: string;
}

/** A client rung is meaningless without a holder, so the list itself is checked. */
export function validateRoStageOrder(stages: readonly RungName[]): void {
  stages.forEach((stage, index) => {
    if (!RO_CLIENT_RUNGS.has(stage)) return;
    if (!stages.slice(0, index).includes("ro-hold")) {
      throw new Error(`${stage} needs ro-hold earlier in the list (the holder keeps the Stage-2 acquisition the client rungs run against)`);
    }
  });
}

export function validateRoHostPreconditions(stages: readonly RungName[], ctx: PreconditionContext): void {
  validateRoStageOrder(stages);
  const wanted = new Set(stages);

  const variant = ctx.roVariant ?? (ctx.roImage || process.env["NS2_RO_IMAGE"] ? "ready" : "probe");
  if (wanted.has("ro-package") || (wanted.has("ro-activate") && variant === "ready")) {
    const image = resolve(ctx.roImage || process.env["NS2_RO_HELPER_IMAGE"] || process.env["NS2_RO_IMAGE"] || join(ctx.runDir, "switch2", "ro", "payload", "main"));
    check(isFileSync(image), `RO payload image is missing: ${image} (required by ro-package / ro-activate ready; validated before ro-hold starts)`);
    const size = statSync(image).size;
    check(size > 0 && size <= MAX_RO_IMAGE_BYTES, `RO package /main size ${size} exceeds 0x${MAX_RO_IMAGE_BYTES.toString(16)} (package.cjs:41): ${image}`);
  }

  const needsStage = wanted.has("hen-stage");
  const needsStart = wanted.has("hen-start");
  if (!needsStage && !needsStart) return;

  // The release half of these checks lives in `validateHenRelease` so the CLI can run it
  // before the radio opens. Running it again here is deliberate and costs nothing: a caller
  // that reaches `runLadder` another way (a test, an embedder) still gets the full check.
  validateHenRelease(ctx.henDir, { stage: needsStage, start: needsStart }, ctx);
}
