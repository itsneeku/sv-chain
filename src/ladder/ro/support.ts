/**
 * Shared pieces of the RO → kaiHEN ladder, plus the host-only pre-checks that
 * run before the holder starts.
 *
 * Two rules live here because every rung depends on them:
 *
 *  - `ro-hold.json` must carry the *deferred* fused Stage-2 proof
 *    (`writeQualification: retained-promotion`, `proofTransport:
 *    fused-transaction-pending`). A hold without it is a retired or
 *    half-finished acquisition, and every later rung against it is
 *    meaningless, so `loadRoHold` refuses it.
 *  - From `ro-fs-bootstrap` (R4) on, the first `root-native-*` command sets
 *    `report.nativeRo` and the acquisition can no longer be retired cleanly.
 *    Those rungs are listed in `RO_REBOOT_BOUNDARY_RUNGS` and a failure in
 *    one writes `ro-reboot-required.json`.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { deadline, trace } from "../../log.ts";
import type { RungContext, RungName } from "../types.ts";
import type { RoHold } from "./state.ts";

export type { RoHold, RoProof, RoShutdown } from "./state.ts";

/** The short-lived rungs that connect to the `ro-hold` controller. */
export const RO_CLIENT_RUNGS: ReadonlySet<RungName> = new Set<RungName>([
  "ro-retained", "ro-root", "ro-fs-bootstrap", "ro-bootstrap-pre", "ro-package",
  "ro-bind", "ro-launch", "ro-activate", "hen-stage", "hen-start",
]);

/** `ro/control.cjs:25` sets `report.nativeRo` on the first `root-native-*` command, so a failure from here on cannot be retired cleanly. */
export const RO_REBOOT_BOUNDARY_RUNGS: ReadonlySet<RungName> = new Set<RungName>([
  "ro-fs-bootstrap", "ro-bootstrap-pre", "ro-package", "ro-bind", "ro-launch",
  "ro-activate", "hen-stage", "hen-start",
]);

/**
 * A native-RO acquisition is only retire-safe once the ladder reached
 * `ro-activate`'s `root-native-package-release`: that closes the donor session
 * and deletes the staged NSP. Stopping clean at R4–R8 still leaves the console
 * mid-RO, so it must reboot rather than retire.
 */
export const RO_RETIRE_SAFE_STAGES: ReadonlySet<RungName> = new Set<RungName>(["ro-activate", "hen-stage", "hen-start"]);

export const THREADS_RETAINED_LINE = "THREADS RETAINED — reboot the console before the next run";
export const RO_REBOOT_LINE = "RO REBOOT REQUIRED — root-native-* started; reboot the console before another run";
export const RO_RESTORATION_UNVERIFIED_LINE = "THREADS RETAINED / RESTORATION UNVERIFIED — reboot the console";

/**
 * Host deadlines, each one step above the engine's own so a timeout names what
 * it was waiting for instead of hanging silently. The engine's own figures:
 * 60 s per controller request in socket mode
 * (`tools/fs-memory.cjs:170`), 5 min for a large retained read, 15 min for
 * `root-native-file-capture`, 30 s for the fast gate, 60 s for the kaiHEN
 * bootstrap thread and 5 min for the acquisition cleanup after handoff.
 * Nothing here is ever *tighter* than the engine's own wait.
 */
export const CONTROLLER_REQUEST_MS = 75_000;
export const CONTROLLER_LARGE_READ_MS = 6 * 60_000;
export const CONTROLLER_FILE_CAPTURE_MS = 16 * 60_000;

export function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(message);
}

export function errorText(error: unknown): string {
  if (error instanceof Error) return error.stack || error.message;
  return String(error);
}

export function readJsonFile<T = Record<string, unknown>>(file: string): T {
  const raw = readFileSync(file, "utf8");
  try {
    return JSON.parse(raw) as T;
  } catch (error) {
    throw new Error(`Invalid JSON at ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export function readJsonSafe<T = Record<string, unknown>>(file: string): T | null {
  try {
    return readJsonFile<T>(file);
  } catch {
    return null;
  }
}

export function atomicWriteJson(file: string, value: unknown): void {
  mkdirSync(dirname(file), { recursive: true });
  const temporary = `${file}.tmp-${process.pid}`;
  writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  renameSync(temporary, file);
}

export function hashFile(file: string): string {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

export function isFileSync(file: string): boolean {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
}

export function isDirectorySync(dir: string): boolean {
  try {
    return statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

export interface RoHeldReport {
  readonly session?: string;
  readonly nativeRo?: {
    readonly worker?: { readonly joined?: boolean };
    readonly donor?: { readonly handle?: number; readonly root?: number; readonly mount?: string; readonly kind?: string; readonly ready?: boolean; readonly files?: ReadonlyArray<{ name: string; sha256: string }> };
  };
  readonly ownedRoot?: { readonly clones?: readonly number[] };
  readonly retainedMemory?: {
    readonly ready?: boolean;
    readonly pending?: boolean;
    readonly promoted?: boolean;
    readonly canonical?: boolean;
    readonly zeroCountVerified?: boolean;
    readonly allocatorLayout?: RoAllocatorLayout;
  };
  readonly memoryControl?: { readonly pending?: boolean };
  readonly cases?: readonly unknown[];
  readonly cleanedUp?: boolean;
  readonly cleanupError?: string | null;
  readonly placementUncertain?: boolean;
  readonly replayUnsafe?: boolean;
  readonly allocatorInterference?: Record<string, unknown>;
}

export interface RoAllocatorLayout {
  readonly profile?: string;
  readonly sdk?: number;
  readonly heapBase?: number;
}

/** `tools/fs-memory.cjs`'s `connect()` result, socket mode: `artifacts` is null, so every proof is read from its on-disk file instead. */
export interface RoMemory {
  readonly info: Record<string, unknown>;
  readonly reportFile: string;
  request(command: Record<string, unknown>): Promise<unknown>;
}

export function holdFilePath(ctx: RungContext): string {
  const explicit = ctx.ro?.holdFile;
  return explicit ? resolve(explicit) : join(ctx.runDir, "switch2", "ro-hold.json");
}

/** Reads and validates `ro-hold.json`. Refuses a hold that does not carry the deferred fused Stage-2 proof — see this file's header. */
export function loadRoHold(ctx: RungContext): RoHold {
  const live = ctx.ro?.holder?.hold;
  const hold = live ?? (() => {
    const file = holdFilePath(ctx);
    if (!existsSync(file)) throw new Error(`RO hold file is missing (run --stage ro-hold first): ${file}`);
    return { ...readJsonFile<Record<string, unknown>>(file), file } as unknown as RoHold;
  })();
  for (const key of ["session", "report", "socketPath", "supervisorReport", "proof", "pid"] as const) {
    check(hold[key] !== undefined && hold[key] !== null, `ro-hold.json is missing ${key}`);
  }
  check(
    hold.proof && hold.proof.writeQualification === "retained-promotion" && hold.proof.proofTransport === "fused-transaction-pending",
    `ro-hold.json does not carry the deferred fused Stage-2 proof: ${JSON.stringify(hold.proof)}`,
  );
  return hold;
}

export function readHoldReport(hold: RoHold): RoHeldReport {
  const report = readJsonFile<RoHeldReport>(hold.report);
  check(report.session === hold.session, "Held acquisition report belongs to another session");
  return report;
}

/** Connects a client rung to the holder's controller socket and proves it is the same acquisition the hold file names. */
export async function connectRoHoldMemory(ctx: RungContext, hold: RoHold): Promise<RoMemory> {
  const { connect } = ctx.requireRun("./switch2/tools/fs-memory.cjs") as { connect: (report: string) => Promise<RoMemory> };
  const memory = await deadline(connect(hold.report), CONTROLLER_REQUEST_MS, `ro: connect to the held controller (${hold.session})`);
  check(memory.info["session"] === hold.session, "Retained endpoint session differs from ro-hold.json");
  return memory;
}

/** One controller request, traced and named. `ms` defaults to one step above the engine's own 60 s socket deadline. */
export async function controllerRequest<T>(memory: RoMemory, command: Record<string, unknown>, what: string, ms: number = CONTROLLER_REQUEST_MS): Promise<T> {
  trace({ rec: "ro-request", command: command["command"], what });
  return (await deadline(memory.request(command), ms, what)) as T;
}

export function roProofPath(ctx: RungContext, hold: RoHold, suffix: string): string {
  return join(ctx.runDir, "switch2", "ro", hold.session + suffix);
}

export function resolveRoImage(ctx: RungContext): string {
  const selected = ctx.ro?.roImage || process.env["NS2_RO_HELPER_IMAGE"] || process.env["NS2_RO_IMAGE"] || join(ctx.runDir, "switch2", "ro", "payload", "main");
  return resolve(selected);
}

export function resolveRoVariant(ctx: RungContext): "probe" | "ready" {
  if (ctx.ro?.roVariant) return ctx.ro.roVariant;
  return ctx.ro?.roImage || process.env["NS2_RO_IMAGE"] ? "ready" : "probe";
}

export function rebootMarkerPath(ctx: RungContext): string {
  return join(ctx.runDir, "switch2", "ro-reboot-required.json");
}

export function writeRebootMarker(ctx: RungContext, stage: RungName, error: string | null): string {
  const file = rebootMarkerPath(ctx);
  atomicWriteJson(file, { stage, error, at: new Date().toISOString() });
  return file;
}

export interface ReleaseFile {
  readonly source: string;
  readonly target: string;
}

/** `hen.cjs:46-98`: the release's `sdcard/` tree, or an older flat layout. */
export function collectSdcardFiles(root: string): ReleaseFile[] {
  const files: ReleaseFile[] = [];
  const walk = (dir: string, prefix: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith(".")) continue;
      const child = join(dir, entry.name);
      const target = `${prefix}/${entry.name}`;
      if (entry.isDirectory()) walk(child, target);
      else if (entry.isFile()) files.push({ source: child, target });
    }
  };
  walk(root, "");
  return files;
}

/**
 * kaiHEN's own directory on the card. Everything outside it — hbmenu, hpak, OunceShell — is a
 * path another homebrew setup may already own, which is what `keepSharedFiles` leaves alone.
 * A structural rule rather than a hardcoded list of three, so a release that adds or renames
 * one of them does not quietly start overwriting a file this was meant to skip.
 */
const HEN_OWN_PREFIX = "/kaihen/";

export function isSharedFile(target: string): boolean {
  return !target.startsWith(HEN_OWN_PREFIX);
}

export interface ReleaseFileOptions {
  /** Stage only kaiHEN's own `/kaihen/**`, leaving hbmenu and the rest of the card untouched. */
  readonly keepSharedFiles?: boolean;
}

export function sdcardFiles(ship: string, options: ReleaseFileOptions = {}): ReleaseFile[] {
  const all = allSdcardFiles(ship);
  return options.keepSharedFiles ? all.filter((file) => !isSharedFile(file.target)) : all;
}

function allSdcardFiles(ship: string): ReleaseFile[] {
  const sdcard = join(ship, "sdcard");
  if (isDirectorySync(sdcard)) return collectSdcardFiles(sdcard);
  const files: ReleaseFile[] = [
    { source: join(ship, "hbmenu.nro"), target: "/hbmenu.nro" },
    { source: join(ship, "hen/main"), target: "/kaihen/bin/hen/main" },
    { source: join(ship, "game/main"), target: "/kaihen/bin/game/main" },
  ];
  const programs = join(ship, "programs");
  if (isDirectorySync(programs)) {
    for (const entry of readdirSync(programs, { withFileTypes: true })) {
      if (entry.isFile() && !entry.name.startsWith(".")) files.push({ source: join(programs, entry.name), target: `/switch/${entry.name}` });
    }
  }
  for (const file of files) check(isFileSync(file.source), `Missing package file: ${file.source} (the release has no sdcard/ folder)`);
  return files;
}

/** `hen.cjs`'s `replacedFiles`: paths an older kaiHEN release left on the card. */
const HEN_REPLACED_FILES: ReadonlyArray<{ path: string; replacement: string }> = [
  { path: "/switch/ounceshell.nro", replacement: "/switch/ounceshell/ounceshell.nro" },
];

export function filesToDelete(files: readonly ReleaseFile[]): string[] {
  const targets = new Set(files.map((file) => file.target));
  return HEN_REPLACED_FILES.filter((file) => targets.has(file.replacement)).map((file) => file.path);
}

/**
 * The release as it is on disk: everything a report or a pre-flight check wants to say about
 * it, read once. Host-only — no console, no radio, no run folder — so this is callable before
 * the radio opens and from `sv-chain doctor`.
 *
 * `ok: false` carries the reason instead of throwing, because doctor wants to print a bad
 * release rather than abort on one; `validateHenRelease` is the throwing half.
 */
export interface ReleaseInspection {
  readonly ship: string;
  readonly ok: boolean;
  /** Why it is not a usable release. Absent when `ok`. */
  readonly problem?: string;
  readonly files: readonly ReleaseFile[];
  readonly totalBytes: number;
  readonly largest?: { readonly target: string; readonly bytes: number };
  readonly bootstrapBytes?: number;
  readonly roMainBytes?: number;
}

/**
 * The mistake this exists for: an unzip that leaves
 * `res/kaihen/kaihen_1_0_0/{bootstrap.bin,sdcard,...}` instead of those at the top. Without
 * it the run dies much later with "RO payload image is missing: …/res/kaihen/sdcard/kaihen/
 * bin/ro/main", which tells a stranger nothing about what is actually wrong.
 *
 * It only *names* the directory it found. It never descends on its own: what gets written to
 * someone's SD card is not a thing to guess at, so the user points `--hen-dir` at it.
 */
function wrapperDirectory(ship: string): string | undefined {
  let entries;
  try {
    entries = readdirSync(ship, { withFileTypes: true });
  } catch {
    return undefined;
  }
  const candidates = entries
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
    .map((entry) => join(ship, entry.name))
    .filter((child) => isDirectorySync(join(child, "sdcard")) && isFileSync(join(child, "bootstrap.bin")));
  // Exactly one, or we have no business naming any of them.
  return candidates.length === 1 ? candidates[0] : undefined;
}

function sizeOf(file: string): number | undefined {
  return isFileSync(file) ? statSync(file).size : undefined;
}

export function inspectRelease(henDir: string): ReleaseInspection {
  const ship = resolve(henDir);
  const empty = { ship, files: [] as ReleaseFile[], totalBytes: 0 };

  if (!isDirectorySync(ship)) return { ...empty, ok: false, problem: `kaiHEN release directory is missing: ${ship}` };

  // The two layouts `sdcardFiles` knows. Neither means it is not a release at all — and that
  // is where the wrapper mistake is worth naming.
  const hasSdcard = isDirectorySync(join(ship, "sdcard"));
  if (!hasSdcard && !isFileSync(join(ship, "hbmenu.nro"))) {
    const wrapper = wrapperDirectory(ship);
    const problem = wrapper
      ? `${ship} does not look like a kaiHEN release (no sdcard/, no bootstrap.bin). ${wrapper} does` +
        ` — point --hen-dir there, or move its contents up one level.`
      : `${ship} does not look like a kaiHEN release: it has no sdcard/ folder and no hbmenu.nro.` +
        ` Unpack a release so that sdcard/ and bootstrap.bin sit directly inside it.`;
    return { ...empty, ok: false, problem };
  }

  let files: readonly ReleaseFile[];
  try {
    files = sdcardFiles(ship);
  } catch (error) {
    return { ...empty, ok: false, problem: errorText(error) };
  }

  let totalBytes = 0;
  let largest: { target: string; bytes: number } | undefined;
  for (const file of files) {
    const bytes = statSync(file.source).size;
    totalBytes += bytes;
    if (!largest || bytes > largest.bytes) largest = { target: file.target, bytes };
  }

  return {
    ship,
    ok: true,
    files,
    totalBytes,
    ...(largest ? { largest } : {}),
    ...(sizeOf(join(ship, "bootstrap.bin")) !== undefined ? { bootstrapBytes: sizeOf(join(ship, "bootstrap.bin"))! } : {}),
    ...(sizeOf(join(ship, "sdcard", "kaihen", "bin", "ro", "main")) !== undefined
      ? { roMainBytes: sizeOf(join(ship, "sdcard", "kaihen", "bin", "ro", "main"))! }
      : {}),
  };
}

/**
 * The half of the RO preconditions that is about the release directory alone, split out of
 * `validateRoHostPreconditions` so it can also run from the CLI **before the radio opens**.
 *
 * That placement is the whole point: a lobby is good for one seat, and a badly shaped release
 * used to cost one — the ladder checked this after the join, the leak and the worker
 * bootstrap. Nothing here needs a console or a run folder, so nothing here should wait for one.
 */
export function validateHenRelease(henDir: string | undefined, needs: { stage: boolean; start: boolean }, options: ReleaseFileOptions = {}): ReleaseInspection {
  const rung = needs.stage ? "hen-stage" : "hen-start";
  check(henDir, `${rung} requires a kaiHEN release directory (ro.henDir)`);

  const release = inspectRelease(henDir);
  check(release.ok, release.problem ?? `kaiHEN release directory is unusable: ${release.ship}`);

  if (needs.stage) {
    const staged = options.keepSharedFiles ? release.files.filter((file) => !isSharedFile(file.target)) : release.files;
    check(staged.length > 0, options.keepSharedFiles
      ? "kaiHEN release has no /kaihen/ files to stage (--keep-shared-files skipped everything else)"
      : "kaiHEN release has no SD-card files");
  }

  if (needs.start) {
    const bootstrap = join(release.ship, "bootstrap.bin");
    check(release.bootstrapBytes !== undefined, `kaiHEN bootstrap.bin is missing: ${bootstrap}`);
    check(
      release.bootstrapBytes! <= MAX_HEN_BOOTSTRAP_BYTES,
      `kaiHEN bootstrap.bin size ${release.bootstrapBytes} exceeds 0x${MAX_HEN_BOOTSTRAP_BYTES.toString(16)} (start-hen.cjs:39)`,
    );
  }

  if (!needs.stage) return release;

  const staged = options.keepSharedFiles ? release.files.filter((file) => !isSharedFile(file.target)) : release.files;
  let total = 0;
  for (const file of staged) {
    const size = statSync(file.source).size;
    check(
      size <= MAX_RELEASE_FILE_BYTES,
      `kaiHEN release file ${file.source} is ${size} B, over the ${MAX_RELEASE_FILE_BYTES} B per-file stage budget; refusing before ro-hold`,
    );
    total += size;
  }
  check(total <= MAX_RELEASE_MATCH_BYTES, `kaiHEN release total ${total} B over the ${MAX_RELEASE_MATCH_BYTES} B whole-release match budget (60 s controller deadline); refusing before ro-hold`);
  check(total <= MAX_RELEASE_STAGE_BYTES, `kaiHEN release total ${total} B over the ${MAX_RELEASE_STAGE_BYTES} B hen-stage rung budget; refusing before ro-hold`);
  return release;
}

/** `ro/start-hen.cjs:39`: the bootstrap text must fit the NRO text segment. */
const MAX_HEN_BOOTSTRAP_BYTES = 0xff80;
/**
 * Per-file wire budget. `root-native-file-stage` gets a deadline scaled by file size
 * (`fs-memory.cjs`'s command table); this cap is what keeps that scaling bounded, since the
 * largest file a release may carry is what sets the longest deadline the engine will ever
 * allow. The true gate is the live transfer at R10 — this only refuses the obviously
 * impossible before the console is committed.
 */
const MAX_RELEASE_FILE_BYTES = 32 * 1024 * 1024;
/** `files-match` hashes console-side (SD reads, not the wire); sized to cover a whole ~62 MiB release with margin. */
const MAX_RELEASE_MATCH_BYTES = 128 * 1024 * 1024;
const MAX_RELEASE_STAGE_BYTES = 150 * 1024 * 1024;

function mib(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/**
 * What a run is about to do to the SD card, in full, before it does any of it.
 *
 * Printed before the radio opens — so before `ro-hold`, which is where the reboot boundary
 * begins. The last line is a real guarantee and not reassurance: the staging list is exactly
 * the release's own `sdcard/` tree plus one delete of a path an older kaiHEN left behind, and
 * nothing in this repository or in `ns2jb/` names Atmosphere, hekate, emuMMC or any other
 * homebrew path.
 */
export function releasePlanLines(release: ReleaseInspection, options: ReleaseFileOptions = {}): string[] {
  const staged = options.keepSharedFiles ? release.files.filter((file) => !isSharedFile(file.target)) : release.files;
  const bytes = staged.reduce((sum, file) => sum + statSync(file.source).size, 0);
  const own = staged.filter((file) => !isSharedFile(file.target));
  const shared = staged.filter((file) => isSharedFile(file.target));

  const written = [...shared.map((file) => file.target), ...(own.length ? [`/kaihen/** (${own.length} files)`] : [])];
  const lines = [
    `kaiHEN release: ${staged.length} files, ${mib(bytes)}  (${release.ship})`,
    `Will be written to the SD card: ${written.join(", ")}`,
  ];

  const deletes = filesToDelete(staged);
  for (const path of deletes) {
    const replacement = HEN_REPLACED_FILES.find((file) => file.path === path)?.replacement;
    lines.push(`Will be deleted: ${path}${replacement ? ` (OunceShell moved into ${replacement.replace(/\/[^/]+$/, "/")})` : ""}`);
  }

  if (options.keepSharedFiles) {
    const skipped = release.files.filter((file) => isSharedFile(file.target));
    lines.push(`Left alone (--keep-shared-files): ${skipped.map((file) => file.target).join(", ") || "nothing"}`);
  }
  lines.push("Nothing else on the card is read or modified.");
  return lines;
}
