/**
 * Each run folder is fresh, so a prior rung's `mounts.json` never
 * carries over — regenerate it in-session via the real, idempotent
 * `inspect-mounts.cjs`'s `inspect()` so `scratch-preflight`/`save-space`/
 * `setup-accounting`/`stage2` are self-contained.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { RungContext } from "./types.ts";

export interface MountsCapture {
  readonly session: string;
  readonly temporaryMount: string;
  readonly mounts: ReadonlyArray<{ readonly name: string; readonly rawName?: string; readonly manager: number; readonly objectId: number }>;
}

export async function ensureMountsJson(ctx: RungContext): Promise<MountsCapture> {
  const { inspect } = ctx.requireRun("./switch2/app/inspect-mounts.cjs") as { inspect: () => Promise<{ file?: string }> };
  const mounts = await inspect();
  const file = mounts.file ?? join(ctx.runDir, "switch2", "app", "mounts.json");
  return JSON.parse(readFileSync(file, "utf8")) as MountsCapture;
}
