/**
 * Rung — save-space (read-only measurement, not a sufficiency gate):
 * queries the cloned user-save filesystem's free/total space and reports
 * which `COMMIT_FILE_BYTES` reduction option would fit. PASSes as long as
 * both queries succeed, even if free space is short — that is the whole
 * point of measuring it here rather than after the fact.
 */
import { withSession, type SessionHandle } from "../with-session.ts";
import { ensureMountsJson } from "../mounts.ts";
import type { RungContext, RungResult } from "../types.ts";

const COMMIT_FILE_BYTES = 0x800000;
const DIRTY_SPAN = 0x100000;
const REQUIRED_BYTES = 0x800000 + 0x400000 + 0x10000;
const OPTION_A_REQ = 0x100000 + 0x400000 + 0x10000;
const OPTION_B_REQ = 0x100000 + 0x40000;

interface PathReply {
  readonly result: number;
  readonly data: Buffer;
}

export async function runSaveSpace(ctx: RungContext): Promise<RungResult> {
  return withSession(ctx, "save-space", async (s: SessionHandle, live, detail) => {
    const mounted = ctx.requireRun("./switch2/app/mounted-save.cjs") as { cloneMountedFilesystem: (s: unknown, name: string, captured: unknown) => Promise<number> };
    const filesystem = ctx.requireRun("./switch2/app/filesystem.cjs") as { pathMethod: (s: unknown, handle: number, method: number, path: string) => Promise<PathReply> };
    const captured = await ensureMountsJson(ctx);
    if (captured.session !== live["session"]) throw new Error("mounts.json belongs to another boot; run inspect-mounts first");

    let handle: number | null = null;
    try {
      const saveMount = captured.mounts.find((item) => item.name === "save");
      if (!saveMount) throw new Error("mounts.json has no save mount");
      if (saveMount.rawName !== "save0" && saveMount.rawName !== "save") throw new Error("mounts.json save entry does not carry its rawName");
      handle = await mounted.cloneMountedFilesystem(s, "save", captured);
      const free = await filesystem.pathMethod(s, handle, 11, "/");
      const total = await filesystem.pathMethod(s, handle, 12, "/");
      detail["save"] = {
        freeResult: `0x${(free.result >>> 0).toString(16)}`,
        totalResult: `0x${(total.result >>> 0).toString(16)}`,
        freeBytes: !free.result && free.data.length >= 8 ? free.data.readBigUInt64LE().toString() : null,
        totalBytes: !total.result && total.data.length >= 8 ? total.data.readBigUInt64LE().toString() : null,
        commitFileBytes: COMMIT_FILE_BYTES,
        dirtySpan: DIRTY_SPAN,
        requiredBytes: REQUIRED_BYTES,
        optionA_req: OPTION_A_REQ,
        optionB_req: OPTION_B_REQ,
      };
      if (free.result || total.result) {
        throw new Error(`save-space query failed: GetFreeSpaceSize result=0x${(free.result >>> 0).toString(16)} GetTotalSpaceSize result=0x${(total.result >>> 0).toString(16)}`);
      }
      const freeBytes = !free.result && free.data.length >= 8 ? free.data.readBigUInt64LE() : null;
      const totalBytes = !total.result && total.data.length >= 8 ? total.data.readBigUInt64LE() : null;
      let option: string;
      if (freeBytes !== null && freeBytes > BigInt(OPTION_A_REQ)) option = "A (COMMIT_FILE_BYTES -> 0x100000, keep 4 MiB gap)";
      else if (freeBytes !== null && freeBytes > BigInt(OPTION_B_REQ)) option = "B (COMMIT_FILE_BYTES -> 0x100000, gap -> 0x40000)";
      else option = "below ~1.06 MiB — fallback needed";
      detail["option"] = option;
      if (totalBytes !== null && totalBytes < BigInt(REQUIRED_BYTES)) detail["commitFileReductionMandatory"] = true;
      return true;
    } finally {
      if (handle !== null && s.handles.has(handle)) await s.close(handle);
    }
  });
}
