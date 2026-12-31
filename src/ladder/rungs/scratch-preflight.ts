/**
 * Rung 5 — scratch-preflight: the first real engine-authored resident-VM
 * program on the call primitive, with FS IPC.
 */
import { withSession, sessionCleanupCheck, type SessionHandle } from "../with-session.ts";
import { ensureMountsJson } from "../mounts.ts";
import type { RungContext, RungResult } from "../types.ts";

export async function runScratchPreflight(ctx: RungContext): Promise<RungResult> {
  return withSession(
    ctx,
    "scratch-preflight",
    async (s: SessionHandle, live, detail) => {
      const { verifyWorkerCode } = ctx.requireRun("./switch2/app/worker.cjs") as { verifyWorkerCode: (s: unknown) => Promise<void> };
      const synchronous = ctx.requireRun("./switch2/app/synchronous.cjs");
      const mounted = ctx.requireRun("./switch2/app/mounted-save.cjs") as { cloneMountedObjects: (s: unknown, names: readonly string[], captured: unknown) => Promise<Record<string, { handle: number }>> };
      const preflight = ctx.requireRun("./switch2/memory/scratch-preflight.cjs") as {
        inventory: (
          s: unknown,
          live: unknown,
          synchronous: unknown,
          code: unknown,
          handles: { save: number; tmp: number },
          label: string,
        ) => Promise<{ summary: { terminal: string; complete: boolean; needsHostInspection: boolean; frameBytes: number; tableBytes: number; packetBytes: number; counts: unknown; timing: { preparedMs: number; totalMs: number }; rpc: unknown } }>;
      };
      const { code } = ctx.requireRun("./switch2/app/worker.cjs") as { code: unknown };

      const verifyStarted = Date.now();
      await verifyWorkerCode(s);
      detail["verifyMs"] = Date.now() - verifyStarted;

      const captured = await ensureMountsJson(ctx);
      if (captured.session !== live["session"]) throw new Error("mounts.json belongs to another boot; run inspect-mounts first");
      const temporaryMount = captured.temporaryMount || (captured.mounts.some((item) => item.name === "tmp") ? "tmp" : "save");
      const copied = await mounted.cloneMountedObjects(s, temporaryMount === "tmp" ? ["save", "tmp"] : ["save"], captured);
      const saved = copied["save"]!.handle;
      const temporary = temporaryMount === "tmp" ? copied["tmp"]!.handle : saved;
      detail["handles"] = { save: saved, tmp: temporary, temporaryMount };

      s.bulkUploads = true;
      s.uploadThreshold = 256;
      const started = Date.now();
      const inventory = await preflight.inventory(s, live, synchronous, code, { save: saved, tmp: temporary }, `stage-scratch-preflight-${Date.now()}`);
      detail["inventoryMs"] = Date.now() - started;
      const summary = inventory.summary;
      const consoleRunMs = summary.timing.totalMs - summary.timing.preparedMs;
      detail["terminal"] = summary.terminal;
      detail["complete"] = summary.complete;
      detail["needsHostInspection"] = summary.needsHostInspection;
      detail["frameBytes"] = summary.frameBytes;
      detail["tableBytes"] = summary.tableBytes;
      detail["packetBytes"] = summary.packetBytes;
      detail["counts"] = summary.counts;
      detail["timing"] = summary.timing;
      detail["rpc"] = summary.rpc;
      detail["consoleRunMs"] = consoleRunMs;
      const safe = (summary.complete && summary.terminal === "success") || (summary.needsHostInspection && summary.terminal === "needs-host-inspection");
      if (!safe) throw new Error(`scratch preflight did not reach a safe terminal: ${JSON.stringify({ terminal: summary.terminal, complete: summary.complete, needsHostInspection: summary.needsHostInspection })}`);
      return true;
    },
    sessionCleanupCheck,
  );
}
