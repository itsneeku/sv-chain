/**
 * Rung — setup-accounting (read-only measurement of where the constant
 * 0xEC0 Stage-2 setup delta enters):
 * replays the `probe-reserved-gap` setup ops and reads a cmd-1009 allocator
 * report after each labelled group, never writing a fix — only recording
 * per-step deltas and a "carrier" classification. Diagnostic only: nothing
 * else in the ladder depends on this rung's PASS/FAIL. It exists to explain
 * the live `reservation-low-water` re-take.
 */
import { withSession, type SessionHandle } from "../with-session.ts";
import { ensureMountsJson } from "../mounts.ts";
import type { RungContext, RungResult } from "../types.ts";

const SETUP_EXPECTED_TOTAL = 0x8100;
const SETUP_EXPECTED_TOTALS = new Set([0x8100, 0x8660]);
const PIN_ALLOCATION_DELTAS = new Set([0x3c90, 0x3f40]);
const MODELS: Readonly<Record<string, number>> = Object.freeze({ A: 0x1c0, B: 0xe0, C: 0, D1: 0x3530, F1: 0x70, F2: 0x4d0, D2: 0x3530, G: 0x3530, H: 0, I: 0, K: 0, J: 0 });

function hex(value: number | bigint | null | undefined): string {
  if (value === null || value === undefined) return "null";
  const n = Number(value);
  return n < 0 ? `-0x${(-n).toString(16)}` : `0x${n.toString(16)}`;
}

function u64(value: number | bigint): Buffer {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64LE(BigInt(value));
  return bytes;
}

function check(ok: boolean, message: string): void {
  if (!ok) throw new Error(message);
}

interface Wire {
  control(value: number): Buffer;
  domain(root: number, command: number): Buffer;
  response(data: Buffer): { result: number; objects: readonly number[] };
}

interface DomainModule {
  wire: Wire;
  openDomain: (s: unknown, label: string) => Promise<{ handle: number; root: number }>;
  send: (s: unknown, label: string, handle: number, request: Buffer, options?: Record<string, unknown>) => Promise<{ result: number; objects: readonly number[]; canonicalResult?: number }>;
  oneHandle: (response: unknown) => number;
  storageSize: (s: unknown, handle: number) => Promise<bigint>;
}

export async function runSetupAccounting(ctx: RungContext): Promise<RungResult> {
  return withSession(ctx, "setup-accounting", async (s: SessionHandle, live, detail) => {
    const domain = ctx.requireRun("./switch2/app/domain.cjs") as DomainModule;
    const wire = domain.wire;
    const mounted = ctx.requireRun("./switch2/app/mounted-save.cjs") as { cloneMountedObjects: (s: unknown, names: readonly string[], captured: unknown) => Promise<Record<string, { handle: number }>> };
    const paths = ctx.requireRun("./switch2/memory/paths.cjs") as {
      paths: (s: unknown, domain: unknown) => { normal: (handle: number, command: number, path: string, input?: Buffer) => Promise<{ result: number; data: Buffer; canonicalResult?: number }> };
      pathBatch: (s: unknown, domain: unknown, live: unknown, base: number, setup: ReadonlyArray<Record<string, unknown>>) => Promise<Array<{ label: string; reply: { result: number } }>>;
      pathPackets: (command: number, data: Buffer, items: ReadonlyArray<{ address: number; size: number }>) => Buffer;
      pathPacket: (command: number, data: Buffer, address: number, size: number) => Buffer;
    };
    const normalizedPath = ctx.requireRun("./switch2/memory/normalized-path.cjs") as (path: string, size: number) => string;
    const fieldCopyMachine = ctx.requireRun("./switch2/memory/stage2-field-copy-machine.cjs") as { COMMIT_FILE_BYTES: number; RETAINED_COMMIT_DIRTY_BLOCKS: number };
    const workerCode = (ctx.requireRun("./switch2/app/thread-code.json") as { functions: Record<string, { offset: number }> }).functions;
    const functions = ctx.requireRun("./shared/sdk-functions.json") as Record<string, { offset: number }>;
    const { packet } = ctx.requireRun("./shared/ipc.cjs") as { packet: (command: number, data: Buffer, options?: Record<string, unknown>) => Buffer };

    const accounting: Record<string, unknown> = {
      q0: null, q0Hex: null, q0Polls: null, q0ReadOk: false,
      qfinal: null, qfinalHex: null, qfinalReadOk: false,
      total: null, totalHex: null,
      expectedTotal: SETUP_EXPECTED_TOTAL, expectedTotalHex: hex(SETUP_EXPECTED_TOTAL),
      runningSum: 0, runningSumHex: "0x0",
      steps: {} as Record<string, unknown>, models: MODELS, carrier: "unattributed",
      gMatchesD: null, gComparison: null, saveSideRan: false,
    };
    detail["setupAccounting"] = accounting;
    const steps = accounting["steps"] as Record<string, unknown>;

    const captured = await ensureMountsJson(ctx);
    if (captured.session !== live["session"]) throw new Error("mounts.json belongs to another boot; run inspect-mounts first");

    const opened: number[] = [];
    let saved = -1;
    let scratchCreated: string | null = null;
    let scratchCleaned = false;
    let scratch: string | null = null;
    let filename: string | null = null;
    let root = -1;
    const tracked = (handle: number): number => {
      if (Number.isInteger(handle) && handle > 0) opened.push(handle);
      return handle;
    };

    const sampleAllocator = async (): Promise<number> => {
      const reply = await s.ipc("Cmd-1009 allocator report", root, 1009);
      if (reply.result || reply.data.length < 48) {
        throw new Error(`cmd-1009 allocator read failed: result=0x${(reply.result >>> 0).toString(16)} dataLen=${reply.data.length} (q0ReadOk=${accounting["q0ReadOk"]} qfinalReadOk=${accounting["qfinalReadOk"]})`);
      }
      return Number(reply.data.readBigUInt64LE(40));
    };
    const memoryPair = async (): Promise<{ lowWater: number; current: number }> => {
      const lowWater = await sampleAllocator();
      const current = await sampleAllocator();
      return { lowWater, current };
    };

    let prevCurrent = 0;
    let runningSum = 0;
    const recordStep = (label: string, delta: number, pair: { lowWater: number; current: number }, model: number, diagnostic = false): void => {
      const entry: Record<string, unknown> = { delta, deltaHex: hex(delta), model, modelHex: hex(model), lowWater: pair.lowWater, lowWaterHex: hex(pair.lowWater), current: pair.current, currentHex: hex(pair.current) };
      if (!diagnostic) {
        runningSum += delta;
        prevCurrent = pair.current;
        entry["runningSum"] = runningSum;
        entry["runningSumHex"] = hex(runningSum);
        accounting["runningSum"] = runningSum;
        accounting["runningSumHex"] = hex(runningSum);
      } else {
        entry["diagnostic"] = true;
      }
      steps[label] = entry;
    };
    const runStep = async (label: string, action: () => Promise<void>, model = MODELS[label] ?? 0): Promise<{ lowWater: number; current: number }> => {
      await action();
      const pair = await memoryPair();
      recordStep(label, prevCurrent - pair.current, pair, model);
      return pair;
    };
    const put = async (address: number, bytes: Buffer): Promise<number> => {
      const aligned = Buffer.alloc(Math.ceil(bytes.length / 4) * 4);
      bytes.copy(aligned);
      await s.write(address, aligned);
      return bytes.length;
    };
    const normal = (handle: number, command: number, path: string, input?: Buffer) => paths.paths(s, domain).normal(handle, command, path, input);
    const cloneMany = async (handles: readonly number[]): Promise<number[]> => {
      const base = s.base + 0x700000;
      const image = Buffer.alloc(handles.length * 4096);
      for (let index = 0; index < handles.length; index++) wire.control(2).copy(image, index * 4096);
      await s.write(base, image);
      const transports = await (s.rpc["batch"] as (calls: ReadonlyArray<{ fn: number; args: readonly number[] }>) => Promise<Array<{ result: number }>>)(
        handles.map((handle, index) => ({ fn: Number(live["sdk"]) + functions["send"]!.offset, args: [base + index * 4096, 4096, handle, 0] })),
      );
      check(transports.every((reply) => reply.result === 0), "gap client clone batch transport failed");
      const replies = await s.readOwnedMany(handles.map((_handle, index) => ({ address: base + index * 4096, bytes: 64 })));
      const clones = replies.map((bytes) => domain.oneHandle(wire.response(bytes)));
      clones.forEach((handle) => {
        s.handles.add(handle);
        tracked(handle);
      });
      return clones;
    };

    try {
      const savedClone = await mounted.cloneMountedObjects(s, ["save"], captured);
      saved = tracked(savedClone["save"]!.handle);
      root = tracked(await s.openService("fsp-srv"));
      const init = await s.ipc("Initialize gap root", root, 1, u64(0), { pid: true });
      check(!init.result, "gap root initialization failed");

      let previous: number | null = null;
      let q0: number | null = null;
      let q0Polls = 0;
      for (let poll = 1; poll <= 500; poll++) {
        const pair = await memoryPair();
        q0Polls = poll;
        if (previous !== null && pair.current === previous) {
          q0 = pair.current;
          break;
        }
        previous = pair.current;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      check(q0 !== null, "cmd-1009 allocator baseline did not settle");
      accounting["q0"] = q0;
      accounting["q0Hex"] = hex(q0);
      accounting["q0Polls"] = q0Polls;
      accounting["q0ReadOk"] = true;
      prevCurrent = q0!;

      let targetRoot: { handle: number; root: number } | null = null;
      let fragmentDrainer: { handle: number; root: number; objects: number[] } | null = null;
      let parking: { handle: number; root: number; objects: number[] } | null = null;
      let gapRefill: { handle: number; root: number; objects: number[] } | null = null;
      await runStep("A", async () => {
        targetRoot = await domain.openDomain(s, "Gap target root");
        tracked(targetRoot.handle);
        fragmentDrainer = { ...(await domain.openDomain(s, "Gap three-page fragment drainer")), objects: [] };
        tracked(fragmentDrainer.handle);
        const parkingDomain = await domain.openDomain(s, "Gap class-2 parking");
        tracked(parkingDomain.handle);
        gapRefill = { ...(await domain.openDomain(s, "Gap class-2 boundary refill")), objects: [] };
        tracked(gapRefill.handle);
        parking = { ...parkingDomain, objects: [] };
      });

      await runStep("B", async () => {
        const request = wire.domain(parking!.root, 400);
        for (let index = 0; index < 7; index++) {
          const reply = await domain.send(s, "Prime class-2 pin holes", parking!.handle, request, { domain: true });
          check(!reply.result && reply.objects.length === 1 && Boolean(reply.objects[0]), "parking cmd-400 open failed");
          parking!.objects.push(reply.objects[0]!);
        }
      });

      let romHandle = -1;
      await runStep("C", async () => {
        const copied = await mounted.cloneMountedObjects(s, ["rom"], captured);
        romHandle = tracked(copied["rom"]!.handle);
      });

      let storage1 = -1;
      await runStep("D1", async () => {
        storage1 = tracked(domain.oneHandle(await s.ipc("Open own gap content", root, 200)));
        const size = await domain.storageSize(s, storage1);
        check(size > 0n, "storage size read failed");
        const romSize = await domain.storageSize(s, romHandle);
        check(romSize === size, "mounted RomFS size differs");
      });

      await runStep("F1", async () => {
        await cloneMany([root]);
      });
      await runStep("F2", async () => {
        await cloneMany(Array(11).fill(saved));
      });

      await runStep("D2", async () => {
        tracked(domain.oneHandle(await s.ipc("Reserve own gap content", root, 200)));
      });

      const nonMutatingSum = runningSum;
      accounting["nonMutatingSum"] = nonMutatingSum;
      accounting["nonMutatingSumHex"] = hex(nonMutatingSum);

      if (nonMutatingSum !== SETUP_EXPECTED_TOTAL) {
        accounting["saveSideRan"] = true;
        scratch = `/NS2_ACCT_${Date.now()}`;
        filename = `${scratch}/commit_data`;
        const commitFileBytes = fieldCopyMachine.COMMIT_FILE_BYTES;
        await runStep("H", async () => {
          const space = await normal(saved, 11, "/");
          check(!space.result && space.data.length >= 8, "GetFreeSpaceSize failed");
          const type = await normal(saved, 7, scratch!);
          check(type.canonicalResult === 0x202, "scratch already exists");
        });
        await runStep("I", async () => {
          const setup = [
            { label: "save scratch", handle: saved, command: 2, filename: scratch },
            { label: "commit file", handle: saved, command: 0, filename, input: Buffer.concat([u64(0), u64(commitFileBytes)]) },
            { label: "empty-path control", handle: saved, command: 7, filename: "" },
          ];
          scratchCreated = scratch;
          const rows = await paths.pathBatch(s, domain, live, s.base + 0x800000, setup);
          const byLabel = new Map(rows.map((row) => [row.label, row.reply]));
          check(!byLabel.get("save scratch")!.result, "scratch creation failed");
          check(!byLabel.get("commit file")!.result, "commit file creation failed");
        });
        await runStep("K", async () => {
          const guard = normalizedPath(`${scratch}/absent`, 0x300);
          const guardPathAddresses = Array.from({ length: 4 }, (_, index) => s.base + 0x42000 + index * 4096);
          for (const [index, address] of guardPathAddresses.entries()) {
            await put(address, Buffer.from((index ? `${guard.slice(0, -1)}${String.fromCharCode(66 + index)}` : guard) + "\0"));
          }
          const guardRequest = paths.pathPackets(5, Buffer.alloc(0), guardPathAddresses.slice(2).map((address) => ({ address, size: 0x301 })));
          const singleGuardRequests = guardPathAddresses.slice(0, 2).map((address) => paths.pathPacket(7, Buffer.alloc(0), address, 0x301));
          for (const bytes of [...singleGuardRequests, guardRequest]) {
            const reply = await domain.send(s, "Ordinary gap path control", saved, bytes);
            check(reply.canonicalResult === 0x202, "path control differs");
          }
        });
        await runStep("J", async () => {
          const file = await normal(saved, 8, filename!, Buffer.from([3, 0, 0, 0]));
          check(!file.result, "commit file did not open");
          const fileResponse = file as unknown as { moves: readonly number[]; copies: readonly number[] };
          check(fileResponse.moves.length === 1 && fileResponse.copies.length === 0, "commit file did not open with exactly one moved handle");
          const fileHandle = fileResponse.moves[0]!;
          try {
            const commitWrites = Array.from({ length: fieldCopyMachine.RETAINED_COMMIT_DIRTY_BLOCKS }, (_value, index) => ({ offset: index * 0x4000, size: 1 }));
            for (const write of commitWrites) check(write.offset + write.size <= commitFileBytes, "commit dirty writes exceed their scratch file");
            const writeData = s.base + 0x1000000;
            const dirtyRequestBase = s.base + 0x2d0000;
            await s.call("memset", writeData, 0x66, Math.max(8, ...commitWrites.map((item) => item.size)));
            const exchange = s.rpc["exchange"] as ((calls: ReadonlyArray<{ fn: number; args: readonly number[] }>, data: Buffer, outputBytes: number) => Promise<{ replies: Array<{ result: number }>; output: Buffer }>) | null;
            if (exchange) {
              const input = Buffer.alloc(commitWrites.length * 0x100);
              commitWrites.forEach((write, index) => {
                packet(1, Buffer.concat([u64(0), u64(write.offset), u64(write.size)]), { send: [{ address: writeData, size: write.size, mode: 1 }] }).copy(input, index * 0x100);
              });
              const calls = [
                ...commitWrites.map((_write, index) => ({ fn: Number(live["sdk"]) + workerCode["memcpy"]!.offset, args: [dirtyRequestBase + index * 0x1000, Number(s.rpc["inputAddress"]) + index * 0x100, 0x100, 0] })),
                ...commitWrites.map((_write, index) => ({ fn: Number(live["sdk"]) + functions["send"]!.offset, args: [dirtyRequestBase + index * 0x1000, 0x1000, fileHandle, 0] })),
                ...commitWrites.map((_write, index) => ({ fn: Number(live["sdk"]) + workerCode["memcpy"]!.offset, args: [Number(s.rpc["outputAddress"]) + index * 0x100, dirtyRequestBase + index * 0x1000, 0x100, 0] })),
              ];
              const exchanged = await exchange(calls, input, commitWrites.length * 0x100);
              const sendBase = commitWrites.length;
              check(commitWrites.every((_write, index) => exchanged.replies[sendBase + index]!.result === 0), "commit dirty-write transport failed");
              for (let index = 0; index < commitWrites.length; index++) {
                const reply = wire.response(exchanged.output.subarray(index * 0x100, (index + 1) * 0x100));
                check(!reply.result, "commit dirty write failed");
              }
            } else {
              const filesystemModule = ctx.requireRun("./switch2/app/filesystem.cjs") as { writeFile: (s: unknown, handle: number, offset: number, data: Buffer, scratch: number) => Promise<void> };
              for (const write of commitWrites) await filesystemModule.writeFile(s, fileHandle, write.offset, Buffer.from([0x66]), writeData);
            }
          } finally {
            if (s.handles.has(fileHandle)) await s.close(fileHandle);
          }
        });
      }

      accounting["qfinal"] = prevCurrent;
      accounting["qfinalHex"] = hex(prevCurrent);
      accounting["qfinalReadOk"] = true;
      const total = (accounting["q0"] as number) - prevCurrent;
      accounting["total"] = total;
      accounting["totalHex"] = hex(total);
      accounting["runningSum"] = runningSum;
      accounting["runningSumHex"] = hex(runningSum);

      const gDomain = await domain.openDomain(s, "Setup-accounting one-path probe domain");
      tracked(gDomain.handle);
      const beforeG = await memoryPair();
      const gReply = await domain.send(s, "Open one-path command-200 target", gDomain.handle, wire.domain(gDomain.root, 200), { domain: true });
      check(!gReply.result && gReply.objects.length === 1 && Boolean(gReply.objects[0]), "one-path domain command-200 failed");
      const afterG = await memoryPair();
      const deltaG = beforeG.current - afterG.current;
      recordStep("G", deltaG, afterG, MODELS["G"]!, true);
      const stepD1 = steps["D1"] as { delta: number; deltaHex: string };
      const stepD2 = steps["D2"] as { delta: number; deltaHex: string };
      const matches = deltaG === stepD1.delta && deltaG === stepD2.delta;
      accounting["gComparison"] = { deltaG, deltaGHex: hex(deltaG), deltaD1: stepD1.delta, deltaD1Hex: stepD1.deltaHex, deltaD2: stepD2.delta, deltaD2Hex: stepD2.deltaHex, matches };
      accounting["gMatchesD"] = matches;

      let carrier = "unattributed";
      const stepC = steps["C"] as { delta: number };
      const stepA = steps["A"] as { delta: number };
      if (SETUP_EXPECTED_TOTALS.has(total)) {
        if (PIN_ALLOCATION_DELTAS.has(stepD1.delta) && stepD1.delta === stepD2.delta) carrier = "H1-pin";
        else if (stepC.delta === 0xec0) carrier = "H2-romclone";
        else if (stepA.delta - 0x1c0 === 0xec0) carrier = "H3-domain";
      }
      accounting["carrier"] = carrier;

      let failure: Error | null = null;
      if (runningSum !== total) failure = new Error(`setup-accounting running sum ${hex(runningSum)} != Q0-Qfinal total ${hex(total)}`);
      else if (!SETUP_EXPECTED_TOTALS.has(total)) {
        failure = new Error(
          `setup-accounting total ${hex(total)} (${total}) != expected ${hex(SETUP_EXPECTED_TOTAL)} (${SETUP_EXPECTED_TOTAL}) or 0x8660 (34400); measured steps: ` +
            Object.entries(steps)
              .filter(([label]) => label !== "G")
              .map(([label, item]) => `${label}=${(item as { deltaHex: string }).deltaHex}`)
              .join(" "),
        );
      }

      if (scratchCreated) {
        try {
          const removed = await normal(saved, 4, scratchCreated);
          check(!removed.result, "gap scratch removal failed");
          const committed = await s.ipc("Commit gap scratch removal", saved, 10);
          check(!committed.result, "gap cleanup commit failed");
          const remains = await normal(saved, 7, scratchCreated);
          check(remains.canonicalResult === 0x202, "gap scratch remains");
          scratchCleaned = true;
        } catch (error) {
          detail["setupAccountingCleanupError"] = error instanceof Error ? error.message : String(error);
          if (!failure) failure = error instanceof Error ? error : new Error(String(error));
        }
      }

      if (failure) throw failure;
      return true;
    } finally {
      if (scratchCreated && !scratchCleaned) {
        try {
          await normal(saved, 4, scratchCreated);
          await s.ipc("Commit gap scratch removal (safety net)", saved, 10);
        } catch (error) {
          detail["setupAccountingCleanupError"] = error instanceof Error ? error.message : String(error);
        }
      }
      for (const handle of opened.reverse()) {
        if (s.handles.has(handle)) {
          try {
            await s.close(handle);
          } catch {
            /* best-effort: a handle close failing here must not mask the rung's real error. */
          }
        }
      }
    }
  });
}
