/**
 * R4 — ro-fs-bootstrap: map out fsp-srv's internals — the 23.0.1 data layout,
 * the Loader↔FS session, the session manager and the seven FS API worker
 * threads.
 *
 * **This is the point of no return.** It is the first `root-native-*` command,
 * which sets `report.nativeRo`, after which the acquisition can no longer be
 * retired cleanly: any failure from here needs a console reboot.
 * The client wrapper writes `ro-reboot-required.json` on a failure; this rung
 * only has to fail honestly.
 *
 * It is also the biggest live unknown in the whole RO stage: the layout shift
 * is **measured**, never assumed — the engine picks
 * a candidate and this rung records which, accepting only 0 or 0x2000, and
 * requires exactly seven workers of 0xc000 bytes each in state 3.
 */
import { resolve } from "node:path";
import { runRoClientRung } from "../ro/client.ts";
import { check, controllerRequest, readJsonFile, roProofPath } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

/** One resident-VM graph, one controller request; the engine's own socket deadline is 60 s. */
const FS_BOOTSTRAP_MS = 5 * 60_000;

interface FsBootstrapReply {
  readonly pending?: boolean;
  readonly layoutStatus?: unknown;
  readonly status?: unknown;
  readonly terminal?: unknown;
  readonly frameBytes?: number;
  readonly tableBytes?: number;
  readonly packetBytes?: number;
  readonly rootAddress?: number;
  readonly notifierAddress?: number;
  readonly eventHandle?: number;
  readonly rootProof?: unknown;
  readonly notifierProof?: unknown;
  readonly timing?: { preparedMs?: number; executedMs?: number };
}

interface LayoutProof {
  readonly session?: string;
  readonly report?: string;
  readonly loaderVtableShift?: number;
  readonly manager?: number;
  readonly table?: number;
  readonly count?: number;
  readonly target?: unknown;
  readonly slots?: unknown;
  readonly waiters?: unknown;
  readonly rootVptr?: unknown;
  readonly probeRange?: unknown;
  readonly dataRange?: unknown;
  readonly heapRange?: unknown;
  readonly threadSentinel?: unknown;
  readonly smAddress?: unknown;
  readonly smHandle?: unknown;
}

interface RingProof {
  readonly session?: string;
  readonly declaredCount?: number;
  readonly nodes?: ReadonlyArray<{ address: number; handle: number; id: number; state: number; size: number; entry: number }>;
}

export function runRoFsBootstrap(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-fs-bootstrap", async ({ hold, memory, build }) => {
    const bootstrap = await controllerRequest<FsBootstrapReply>(memory, { command: "root-native-fs-bootstrap" }, "ro-fs-bootstrap: root-native-fs-bootstrap", FS_BOOTSTRAP_MS);
    check(
      bootstrap && bootstrap.pending === false && bootstrap.rootAddress && bootstrap.notifierAddress && bootstrap.eventHandle,
      "Fused FS bootstrap returned incomplete ownership",
    );

    const layoutFile = roProofPath(ctx, hold, "-layout.json");
    const ringFile = roProofPath(ctx, hold, "-thread-ring.json");
    const layout = readJsonFile<LayoutProof>(layoutFile);
    const ring = readJsonFile<RingProof>(ringFile);
    check(layout.session === hold.session && ring.session === hold.session, "FS bootstrap proofs belong to another session");
    check(layout.report && resolve(String(layout.report)) === memory.reportFile, "FS bootstrap layout proof belongs to another report");
    check([0, 0x2000].includes(Number(layout.loaderVtableShift)), `FS bootstrap selected an unknown layout shift: ${layout.loaderVtableShift}`);

    const nodes = ring.nodes ?? [];
    check(
      nodes.length === 7 && nodes.every((node) => node.state === 3 && node.size === 0xc000 && node.handle > 0 && node.id > 0),
      `FS API worker ring shape differs: ${nodes.length} nodes`,
    );

    const timing = bootstrap.timing ?? {};
    build.detail["bootstrap"] = {
      layoutStatus: bootstrap.layoutStatus, status: bootstrap.status, terminal: bootstrap.terminal,
      frameBytes: bootstrap.frameBytes, tableBytes: bootstrap.tableBytes, packetBytes: bootstrap.packetBytes,
      rootAddress: bootstrap.rootAddress, notifierAddress: bootstrap.notifierAddress, eventHandle: bootstrap.eventHandle,
      rootProof: bootstrap.rootProof ?? null, notifierProof: bootstrap.notifierProof ?? null, timing,
    };
    build.detail["layout"] = {
      file: layoutFile, shift: layout.loaderVtableShift, manager: layout.manager, table: layout.table, count: layout.count,
      target: layout.target, slots: layout.slots, waiters: layout.waiters, rootVptr: layout.rootVptr,
      probeRange: layout.probeRange, dataRange: layout.dataRange, heapRange: layout.heapRange,
      threadSentinel: layout.threadSentinel, smAddress: layout.smAddress, smHandle: layout.smHandle,
    };
    build.detail["ring"] = {
      file: ringFile, declaredCount: ring.declaredCount,
      nodes: nodes.map((node) => ({ address: node.address, handle: node.handle, id: node.id, state: node.state, size: node.size, entry: node.entry })),
    };

    // The graph's own cost sizes the 60 s ceiling, so it is reported, not just checked.
    check(typeof timing.preparedMs === "number" && typeof timing.executedMs === "number", "FS bootstrap timing is missing");
    build.timing["preparedMs"] = timing.preparedMs;
    build.timing["executedMs"] = timing.executedMs;
    console.log(
      `ro-fs-bootstrap: shift=0x${Number(layout.loaderVtableShift).toString(16)} manager=0x${Number(layout.manager).toString(16)}` +
        ` table=0x${Number(layout.table).toString(16)} workers=7 layoutFile=${layoutFile}` +
        ` preparedMs=${timing.preparedMs.toFixed(1)} executedMs=${timing.executedMs.toFixed(1)}`,
    );
  });
}
