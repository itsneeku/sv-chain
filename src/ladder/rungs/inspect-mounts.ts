/**
 * Rung 1 — inspect-mounts: the `QueryMemory(main+0x2011b0)` pre-check, the
 * three `MAIN_GADGETS` byte verifications, then the frozen engine's own
 * `inspect-mounts.cjs`. Everything here is an unmodified engine call; the
 * only new logic is the pre-check itself and assembling the verdict. The
 * pre-check runs before `inspect()` on purpose: if `main` does not report
 * RX with attributes 0, rungs 3-6 are all dead on arrival.
 */
import type { RungContext, RungResult } from "../types.ts";

const MAIN_GADGET_QUERY_OFFSET = 0x2011b0;

interface MemoryInfo {
  readonly result: number;
  readonly address: bigint | number;
  readonly size: bigint | number;
  readonly type: number;
  readonly attributes: number;
  readonly permissions: number;
}

interface Rpc {
  query(address: number): Promise<MemoryInfo>;
  verifyFunction(address: number, bytes: Buffer): Promise<unknown>;
}

interface VerificationEntry {
  readonly offset: number;
  readonly bytes: string;
  readonly label: string;
}

export async function runInspectMounts(ctx: RungContext): Promise<RungResult> {
  const started = Date.now();
  const detail: Record<string, unknown> = {};
  try {
    const { client, live } = ctx.requireRun("./switch2/app/rpc.cjs") as { client: () => Promise<Rpc>; live: Record<string, unknown> };
    const { mainVerificationEntries } = ctx.requireRun("./switch2/app/worker.cjs") as { mainVerificationEntries: () => VerificationEntry[] };
    const rpc = await client();
    const main = Number(live["main"]);
    const addr = main + MAIN_GADGET_QUERY_OFFSET;

    const region = await rpc.query(addr);
    detail["mainRegion"] = { address: Number(region.address), size: Number(region.size), type: region.type, attributes: region.attributes, permissions: region.permissions };
    if (region.result || region.permissions !== 5 || region.attributes !== 0 || !(Number(region.address) <= addr && addr < Number(region.address) + Number(region.size))) {
      throw new Error(`main+0x${MAIN_GADGET_QUERY_OFFSET.toString(16)} is not RX/attributes-0 (permissions=${region.permissions}, attributes=${region.attributes}): the main code mapping cannot be verified`);
    }

    const entries = mainVerificationEntries();
    for (const entry of entries) {
      await rpc.verifyFunction(main + entry.offset, Buffer.from(entry.bytes, "hex"));
    }
    detail["mainGadgets"] = entries.length;

    const { inspect } = ctx.requireRun("./switch2/app/inspect-mounts.cjs") as { inspect: () => Promise<{ mounts: Array<{ name: string }> }> };
    const mounts = await inspect();
    const names = mounts.mounts.map((m) => m.name);
    detail["mounts"] = names;
    if (!names.includes("save") || !names.includes("rom")) {
      throw new Error(`required mounts missing: got [${names.join(", ")}]`);
    }

    return { stage: "inspect-mounts", passed: true, verdict: "PASS", detail, timing: { totalMs: Date.now() - started }, threadsRetained: false, cleanup: {}, error: null };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { stage: "inspect-mounts", passed: false, verdict: "FAIL", detail, timing: { totalMs: Date.now() - started }, threadsRetained: false, cleanup: {}, error: message };
  }
}
