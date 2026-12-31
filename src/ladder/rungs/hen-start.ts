/**
 * R11 — hen-start: map kaiHEN's `bootstrap.bin` as an NRO and run its entry
 * on an SDK thread, after `retire-handoff` transfers every borrowed handle
 * out of the acquisition.
 *
 * This rung consumes the acquisition: kaiHEN owns the FS foothold afterwards
 * and keeps it when the game exits. A bootstrap thread that did not join, or
 * a pending thread, means a console-side thread is still live — threads
 * retained, reboot, no further rungs.
 */
import { join, resolve } from "node:path";
import { deadline, DeadlineExceeded } from "../../log.ts";
import { runRoClientRung } from "../ro/client.ts";
import { check, filesToDelete, isFileSync, readJsonFile, RO_RESTORATION_UNVERIFIED_LINE, sdcardFiles, type ReleaseFile } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

/** `start-hen.cjs`'s own waits are 60 s for the bootstrap thread and 5 min for the acquisition cleanup after handoff. */
const HEN_START_MS = 10 * 60_000;

interface Started { readonly file: string; readonly pid?: number }
interface StartRecord {
  readonly operation?: number;
  readonly result?: number;
  readonly pid?: number;
  readonly joined?: boolean;
  readonly pendingThread?: unknown;
  readonly thread?: unknown;
  readonly handoff?: { handles?: readonly unknown[]; ownershipTransferred?: unknown; cleanedUp?: boolean; cleanupFinished?: unknown; inputsClosed?: unknown; closeDeferred?: unknown };
  readonly stagedFiles?: readonly unknown[];
  readonly removedFiles?: readonly unknown[];
  readonly gateRestoreResult?: number | null;
  readonly gateRestorePending?: boolean;
  readonly channelRestoreResult?: number | null;
}

export function runHenStart(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "hen-start", async ({ build }) => {
    const henDir = ctx.ro?.henDir;
    check(henDir, "hen-start requires a kaiHEN release directory (ro.henDir)");
    const ship = resolve(henDir);
    const bootstrapPath = join(ship, "bootstrap.bin");
    check(isFileSync(bootstrapPath), `kaiHEN bootstrap.bin is missing: ${bootstrapPath}`);

    // Same filter as `hen-stage`: `start-hen.cjs` stages this list again (everything already
    // matches, so nothing moves) and asks for the deletes. Applying `keepSharedFiles` in only
    // one of the two rungs would delete `/switch/ounceshell.nro` without ever writing its
    // replacement — `filesToDelete` drops the delete on its own once the replacement is not
    // in the list.
    const files = sdcardFiles(ship, ctx.ro ?? {});
    const deletes = filesToDelete(files);
    build.detail["ship"] = ship;
    build.detail["files"] = files.map((file: ReleaseFile) => ({ target: file.target, source: file.source }));
    build.detail["deletes"] = deletes;

    const startHen = ctx.requireRun("./switch2/ro/start-hen.cjs") as { main: (bootstrap: string, files: readonly ReleaseFile[], deletes: readonly string[]) => Promise<Started> };
    let started: Started;
    try {
      started = await deadline(startHen.main(bootstrapPath, files, deletes), HEN_START_MS, "hen-start: kaiHEN bootstrap thread");
    } catch (error) {
      if (error instanceof DeadlineExceeded) {
        // The bootstrap runs on a console SDK thread: a host timeout cannot say it stopped.
        build.threadsRetained = true;
        build.detail["rebootRequired"] = true;
        console.log(RO_RESTORATION_UNVERIFIED_LINE);
      }
      throw error;
    }

    const record = readJsonFile<StartRecord>(started.file);
    const handoff = record.handoff ?? {};
    if (record.joined !== true || record.pendingThread) {
      build.threadsRetained = true;
      build.detail["rebootRequired"] = true;
      console.log(RO_RESTORATION_UNVERIFIED_LINE);
    }
    check(record.joined === true, "kaiHEN bootstrap thread did not join");
    check(record.operation === 10 && record.result === 0, `kaiHEN bootstrap operation failed: operation=${record.operation} result=0x${Number(record.result).toString(16)}`);
    check(Array.isArray(handoff.handles) && handoff.handles.length > 0, "HEN handoff handle set is missing");
    check(handoff.cleanedUp === true, "FS handoff acquisition cleanup did not complete");

    build.detail["pid"] = started.pid;
    build.detail["startupFile"] = started.file;
    build.detail["startup"] = {
      operation: record.operation, result: record.result, pid: record.pid, joined: record.joined, thread: record.thread,
      handoff: { handles: handoff.handles, ownershipTransferred: handoff.ownershipTransferred ?? null, cleanedUp: handoff.cleanedUp, cleanupFinished: handoff.cleanupFinished ?? null, inputsClosed: handoff.inputsClosed ?? null, closeDeferred: handoff.closeDeferred ?? null },
      stagedFiles: record.stagedFiles ?? [], removedFiles: record.removedFiles ?? [],
      gateRestoreResult: record.gateRestoreResult ?? null, gateRestorePending: record.gateRestorePending === true,
      channelRestoreResult: record.channelRestoreResult ?? null,
    };
    console.log(`hen-start: HEN PID ${started.pid} operation=${record.operation} result=0 handoffHandles=${handoff.handles!.length} cleanedUp=${handoff.cleanedUp} file=${started.file}`);
  });
}
