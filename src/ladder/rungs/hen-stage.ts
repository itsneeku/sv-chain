/**
 * R10 — hen-stage: put every file of the kaiHEN release on the SD card
 * through the owned FS root, skipping the ones that already hash-match
 * **on the console**.
 *
 * Smallest file first, deliberately: each `root-native-file-stage` wraps a
 * whole file in one controller request, and the throughput of that command has
 * been measured exactly twice. Going smallest-first means a throughput problem
 * shows up on a cheap file, and the per-file B/s this rung records is the
 * measurement itself.
 *
 * The closing `root-native-files-match` is not a formality: it is the console
 * saying every file is there and correct, which is the only claim worth
 * making before `hen-start` maps one of them.
 */
import { statSync } from "node:fs";
import { resolve } from "node:path";
import { trace } from "../../log.ts";
import { runRoClientRung } from "../ro/client.ts";
import { check, controllerRequest, hashFile, readHoldReport, sdcardFiles } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

/**
 * One whole file in one controller request. The engine scales its own deadline by the file's
 * size at a 128 KiB/s assumed floor (`tools/fs-memory.cjs`, `FILE_STAGE_FLOOR_BYTES_PER_SECOND`),
 * with a 60 s minimum. This stays one step above it, the way every other host deadline here
 * does, so a timeout names the file it was waiting for instead of surfacing as a bare socket
 * error. Never tighter than the engine's own wait — that is the rule the whole table follows.
 */
const FILE_STAGE_FLOOR_BYTES_PER_SECOND = 128 * 1024;
const FILE_STAGE_MIN_MS = 75_000;
const FILE_STAGE_HEADROOM_MS = 15_000;

export function fileStageDeadlineMs(bytes: number): number {
  return Math.max(FILE_STAGE_MIN_MS, Math.ceil((bytes / FILE_STAGE_FLOOR_BYTES_PER_SECOND) * 1000) + FILE_STAGE_HEADROOM_MS);
}

/** `files-match` hashes console-side over a whole release, not over the wire. */
/** `files-match` hashes the whole release console-side in one request; the engine scales its own
 * deadline by the total bytes at a 512 KiB/s floor, so this must stay above that for any release
 * the host accepts (128 MiB -> 256 s). */
export const FILES_MATCH_MS = 5 * 60_000;

interface Staged { readonly path?: string; readonly sha256?: string; readonly size?: number }

export function runHenStage(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "hen-stage", async ({ hold, memory, build }) => {
    const henDir = ctx.ro?.henDir;
    check(henDir, "hen-stage requires a kaiHEN release directory (ro.henDir)");
    const ship = resolve(henDir);
    const files = sdcardFiles(ship, ctx.ro ?? {});
    check(files.length > 0, "kaiHEN release has no SD-card files");

    const report = readHoldReport(hold);
    const root = report.ownedRoot?.clones?.[0];
    check(Number.isInteger(root), "Owned FS root is missing");

    const entries = files.map((file) => ({ ...file, size: statSync(file.source).size, sha256: hashFile(file.source) }));
    const request = files.map(({ source, target }) => ({ source, target }));
    const matched = await controllerRequest<unknown[]>(memory, { command: "root-native-files-match", root, files: request }, "hen-stage: hash-match the release on console", FILES_MATCH_MS);
    check(Array.isArray(matched) && matched.length === entries.length, "SD-card file match returned the wrong length");

    const order = entries.map((entry, index) => ({ ...entry, index })).sort((left, right) => left.size - right.size || left.index - right.index);
    const results: Array<Record<string, unknown>> = [];
    const started = Date.now();
    for (const entry of order) {
      if (matched[entry.index] === true) {
        results.push({ target: entry.target, size: entry.size, sha256: entry.sha256, unchanged: true, ms: 0, bytesPerSecond: null });
        console.log(`hen-stage: unchanged ${entry.target} (${entry.size} B)`);
        continue;
      }
      const t0 = Date.now();
      const staged = await controllerRequest<Staged>(memory, { command: "root-native-file-stage", root, target: entry.target, source: entry.source }, `hen-stage: stage ${entry.target} (${entry.size} B)`, fileStageDeadlineMs(entry.size));
      const ms = Date.now() - t0;
      check(
        staged && staged.path === `@Sdcard:${entry.target}` && staged.sha256 === entry.sha256 && staged.size === entry.size,
        `SD-card file stage differs for ${entry.target}`,
      );
      const bytesPerSecond = ms > 0 ? (entry.size * 1000) / ms : null;
      results.push({ target: entry.target, size: entry.size, sha256: entry.sha256, unchanged: false, ms, bytesPerSecond });
      trace({ rec: "hen-stage-file", target: entry.target, size: entry.size, ms, bytesPerSecond });
      console.log(`hen-stage: staged ${entry.target} ${entry.size} B in ${ms.toFixed(1)} ms${bytesPerSecond === null ? "" : ` (${(bytesPerSecond / 1024).toFixed(1)} KiB/s)`}`);
    }
    const totalMs = Date.now() - started;

    const confirmed = await controllerRequest<unknown[]>(memory, { command: "root-native-files-match", root, files: request }, "hen-stage: confirm every staged file on console", FILES_MATCH_MS);
    check(
      Array.isArray(confirmed) && confirmed.length === files.length && confirmed.every(Boolean),
      `Staged SD-card files did not hash-match on console: ${JSON.stringify(confirmed)}`,
    );

    const totalBytes = entries.reduce((sum, entry) => sum + entry.size, 0);
    const stagedCount = results.filter((item) => item["unchanged"] !== true).length;
    Object.assign(build.detail, { ship, root, fileCount: entries.length, stagedCount, unchangedCount: results.length - stagedCount, totalBytes, totalMs, results, confirmedOnConsole: true });
    build.timing["totalMs"] = totalMs;
    console.log(`hen-stage: files=${entries.length} staged=${stagedCount} bytes=${totalBytes} totalMs=${totalMs.toFixed(1)} consoleHashMatch=true`);
  });
}
