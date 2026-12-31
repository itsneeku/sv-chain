/**
 * The frozen rung-report contract: the `STAGE-JSON` shape, carried over
 * field-for-field so old captures stay meaningful if anything is ever
 * compared side by side.
 */

import type { RoLadderState } from "./ro/state.ts";

/** The qualification ladder through `stage2`, then the RO → kaiHEN ladder (R0–R11), in the order they run. */
export type RungName =
  | "inspect-mounts" | "session" | "resident-core" | "worker-pool" | "scratch-preflight" | "save-space" | "setup-accounting" | "stage2"
  | "ro-preflight" | "ro-hold" | "ro-retained" | "ro-root" | "ro-fs-bootstrap" | "ro-bootstrap-pre"
  | "ro-package" | "ro-bind" | "ro-launch" | "ro-activate" | "hen-stage" | "hen-start";

export interface RungResult {
  readonly stage: RungName;
  readonly passed: boolean;
  readonly verdict: "PASS" | "FAIL";
  readonly detail: Readonly<Record<string, unknown>>;
  readonly timing: Readonly<Record<string, number>>;
  /** A rung must never retry or free anything once this is true: the console needs a reboot before another rung runs. */
  readonly threadsRetained: boolean;
  readonly cleanup: Readonly<Record<string, unknown>>;
  readonly error: string | null;
}

/** What every rung body needs: a `require` rooted at the run folder (so it reaches the frozen engine's stage modules the same way `ns2jb_stage.cjs` does) and the validated addresses `connectEngine` produced. */
export interface RungContext {
  readonly runDir: string;
  readonly requireRun: (relative: string) => unknown;
  readonly live: Readonly<Record<string, unknown>>;
  /**
   * `session`'s write/readOwned round-trip size. Defaults to the live figure,
   * 0x40000 (256 KiB), which the offline `MockConsole` handles too; override
   * it only to make the round-trip deliberately small or large.
   */
  readonly sessionRoundtripBytes?: number;
  /**
   * The RO ladder's shared state: the live Stage-2 holder and how far the
   * ladder got. Every rung from `ro-hold` on reads it; the eight
   * qualification rungs ignore it.
   */
  readonly ro?: RoLadderState;
}
