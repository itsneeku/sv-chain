/**
 * R3 — ro-root: open our own `fsp-srv` session, initialized with our own PID,
 * which is how everything after this gets ordinary privileged FS IPC
 * including the SD card.
 *
 * `root-open` is **not** a `root-native-*` command, so this is still the cheap
 * half of the ladder: a failure here can be retired cleanly, and
 * `fs-root-control.cjs:19` makes it idempotent, so the rung can be re-fired.
 */
import { runRoClientRung } from "../ro/client.ts";
import { check, controllerRequest } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

interface OwnedRoot {
  readonly session?: string;
  readonly initialized?: boolean;
  readonly clones?: readonly number[];
  readonly created?: unknown;
  readonly initializedAt?: unknown;
}

export function runRoRoot(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-root", async ({ memory, build }) => {
    const root = await controllerRequest<OwnedRoot>(memory, { command: "root-open" }, "ro-root: root-open");
    check(
      root && root.initialized === true && Array.isArray(root.clones) && root.clones.length === 1,
      `Dedicated FS root did not initialize: ${JSON.stringify(root)}`,
    );
    build.detail["ownedRoot"] = { session: root.session, initialized: root.initialized, clones: root.clones, created: root.created ?? null, initializedAt: root.initializedAt ?? null };
    console.log(`ro-root: initialized=true clones=1 handle=0x${Number(root.clones![0]).toString(16)}`);
  });
}
