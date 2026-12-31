/**
 * What the RO rungs share across one ladder run.
 *
 * In the Python harness the holder was a separate long-lived *process* and the
 * client rungs were short-lived processes that found it through
 * `ro-hold.json`. Here there is one process, so the holder
 * is a live object on this state and the clients reach the same controller the
 * same way they always did — over its socket, with `artifacts` null and the
 * engine's own 60 s per-request deadline. `ro-hold.json` is still written: it
 * is the contract an outside process (or a later run with `--hold`) reads, and
 * it is the file the live-proven client code validates against.
 *
 * This file holds only types, so it can be imported from `types.ts` without a
 * runtime cycle.
 */
import { statSync } from "node:fs";
import { join } from "node:path";
import type { RungName } from "../types.ts";

/** The deferred fused Stage-2 handoff, as `verify-proof.cjs` re-exports it. */
export interface RoProof {
  readonly writeQualification?: string;
  readonly proofTransport?: string;
}

/** `<run>/switch2/ro-hold.json`: what the holder publishes and every client rung reads. */
export interface RoHold {
  readonly session: string;
  readonly report: string;
  readonly socketPath: string;
  readonly supervisorReport: string;
  readonly proof: RoProof;
  readonly pid: number;
  readonly file: string;
}

/** How the holder finally let go of the Stage-2 acquisition. */
export interface RoShutdown {
  readonly retired: boolean;
  readonly cleanedUp: boolean;
  readonly abandoned?: boolean;
  readonly rebootRequired?: boolean;
  readonly alreadyCleanedUp?: boolean;
  readonly ladderComplete: boolean;
  readonly lastStage?: RungName | null;
  readonly reason?: string;
  readonly report?: string | null;
  readonly error?: string;
  /** Where the shutdown record was written. */
  readonly file?: string;
}

export interface RoHolderHandle {
  readonly hold: RoHold;
  /** Retires or abandons the held acquisition, per the point of no return at `ro-fs-bootstrap`. Runs once. */
  shutdown(): Promise<RoShutdown>;
}

export interface RoRunOptions {
  /** kaiHEN release directory (`res/kaihen`), needed by `hen-stage` and `hen-start`. */
  readonly henDir?: string;
  /**
   * Stage only kaiHEN's own `/kaihen/**`, leaving the paths another homebrew setup may own —
   * `/hbmenu.nro`, `/switch/hpak.nro`, `/switch/ounceshell/ounceshell.nro` — exactly as they
   * are. The delete of the old `/switch/ounceshell.nro` goes with them, since removing it
   * without writing the replacement would take away a working OunceShell.
   *
   * Off by default, and that is the right default: the release ships those files because
   * kaiHEN needs versions that match it.
   */
  readonly keepSharedFiles?: boolean;
  /** The RO replacement image. Defaults to the engine's own `ro/payload/main` (the probe payload). */
  readonly roImage?: string;
  /** `probe` proves code execution hardest; `ready` is the kaiHEN frontend path. Defaults to `ready` when an image was named. */
  readonly roVariant?: "probe" | "ready";
  /** A `ro-hold.json` written elsewhere. Defaults to `<run>/switch2/ro-hold.json`. */
  readonly holdFile?: string;
}

/** The one mutable thing a ladder run carries: the live holder and how far the ladder got. */
export interface RoLadderState extends RoRunOptions {
  holder: RoHolderHandle | null;
  /**
   * The requested ladder's final rung, set only once every requested rung has
   * passed — `serve_qualify_live.py` wrote `ro-ladder-complete.json` on
   * exactly that condition. Null means "the ladder did not finish", which is
   * what makes a native-RO acquisition refuse to retire.
   */
  lastStage: RungName | null;
}

/**
 * The RO replacement image a kaiHEN release keeps, mirroring `hen.cjs:33-35` and
 * `serve_qualify_live.py`'s `_derive_ro_image`: `sdcard/kaihen/bin/ro/main`, or `ro/main` on older
 * releases.
 *
 * Without this, naming only `--hen-dir` (which is all the runbook passes) leaves `roImage` unset,
 * the variant falls back to `probe`, and the ladder runs the engine's 4.7 KB probe payload — every
 * rung passes and kaiHEN is never reached.
 *
 * When a release directory holds neither file this returns the path anyway, exactly as the Python
 * does, and that is deliberate on both sides: a named image selects the `ready` variant, and the
 * host preconditions then refuse the run with "RO payload image is missing". Returning undefined
 * would fall back to `probe` and resurrect the silent pass this function exists to prevent.
 * `--hen-dir res/kaihen/sdcard` — one level too deep — is all it takes.
 */
export function deriveRoImage(henDir: string): string {
  const current = join(henDir, "sdcard", "kaihen", "bin", "ro", "main");
  if (isFile(current)) return current;
  const legacy = join(henDir, "ro", "main");
  if (isFile(legacy)) return legacy;
  return current;
}

/** `existsSync` is true for a directory; the Python this mirrors asks `is_file()`. */
function isFile(path: string): boolean {
  return statSync(path, { throwIfNoEntry: false })?.isFile() ?? false;
}

export function newRoLadderState(options: RoRunOptions = {}): RoLadderState {
  const derived = options.roImage || !options.henDir ? undefined : deriveRoImage(options.henDir);
  return { ...options, ...(derived ? { roImage: derived } : {}), holder: null, lastStage: null };
}
