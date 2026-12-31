/**
 * R5 — ro-bootstrap-pre: export the seven FS API worker handles and the
 * Loader session out of fsp-srv, open `pm:shell` through fsp-srv's own SM
 * client, and prove the owned notifier event can be cleared, signalled and
 * waited deterministically.
 *
 * The six event steps are what arms the Loader gate at R8 (`gate.cjs:19`
 * parks Loader on this event), so they are checked step by step: clear →
 * wait `0xea01` → signal → wait 0 → clear → wait `0xea01`. Timeout 0 means
 * "poll", so `0xea01` is the *expected* unsignalled answer, not an error.
 *
 * The checks compare the live console reply against the proof files the
 * engine wrote — not the engine's own constants against themselves.
 */
import { resolve } from "node:path";
import { runRoClientRung } from "../ro/client.ts";
import { check, controllerRequest, readJsonFile, roProofPath } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

const BOOTSTRAP_PRE_MS = 5 * 60_000;

/** `bootstrap-plan.cjs:239-252`: the notifier protocol, in order, with the result each step must return. */
const RO_EVENT_STEPS: ReadonlyArray<readonly [string, number]> = [
  ["event-clear", 0], ["wait-zero", 0xea01], ["event-signal", 0],
  ["wait-zero", 0], ["event-clear", 0], ["wait-zero", 0xea01],
];

interface BootstrapPreReply {
  readonly pending?: boolean;
  readonly status?: number;
  readonly terminal?: string;
  readonly files?: { event?: string; sm?: string };
  readonly frameBytes?: number;
  readonly tableBytes?: number;
  readonly packetBytes?: number;
  readonly loaderHandle?: number;
  readonly workerHandles?: readonly number[];
  readonly serviceManager?: number;
  readonly pmShell?: number;
  readonly eventWrite?: number;
  readonly timing?: { preparedMs?: number; executedMs?: number };
}

interface GateProof {
  readonly session?: string;
  readonly report?: string;
  readonly verified?: boolean;
  readonly sourceHandle?: number;
  readonly read?: number;
  readonly write?: number;
  readonly calls?: ReadonlyArray<{ operation: string; result: number }>;
}

interface SmProof {
  readonly session?: string;
  readonly report?: string;
  readonly program?: { result?: number };
  readonly service?: { result?: number };
  readonly export?: { handle?: number };
}

export function runRoBootstrapPre(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-bootstrap-pre", async ({ hold, memory, build }) => {
    const layoutFile = roProofPath(ctx, hold, "-layout.json");
    const layout = readJsonFile<{ report?: string }>(layoutFile);
    check(layout.report && resolve(String(layout.report)) === memory.reportFile, "Layout proof belongs to another report");

    const bootstrap = await controllerRequest<BootstrapPreReply>(memory, { command: "root-native-bootstrap-pre", layout }, "ro-bootstrap-pre: root-native-bootstrap-pre", BOOTSTRAP_PRE_MS);
    check(
      bootstrap && bootstrap.pending === false && bootstrap.status === 1 && bootstrap.terminal === "success",
      `RO bootstrap graph failed: ${JSON.stringify({ status: bootstrap?.status, terminal: bootstrap?.terminal })}`,
    );

    const files = bootstrap.files ?? {};
    const gateFile = files.event ?? roProofPath(ctx, hold, "-gate-event.json");
    const smFile = files.sm ?? roProofPath(ctx, hold, "-sm-proof.json");
    const gate = readJsonFile<GateProof>(gateFile);
    const sm = readJsonFile<SmProof>(smFile);

    check(gate.session === hold.session && gate.report && resolve(String(gate.report)) === memory.reportFile, "RO bootstrap event proof belongs to another session/report");
    check(sm.session === hold.session && sm.report && resolve(String(sm.report)) === memory.reportFile, "RO bootstrap SM proof belongs to another session/report");

    const sourceHandle = gate.sourceHandle;
    const readHandle = gate.read;
    const writeHandle = gate.write;
    check(
      Number.isSafeInteger(sourceHandle) && sourceHandle! > 0 &&
        Number.isSafeInteger(readHandle) && readHandle! > 0 &&
        Number.isSafeInteger(writeHandle) && writeHandle! > 0 &&
        writeHandle === bootstrap.eventWrite &&
        sm.export && sm.export.handle === bootstrap.serviceManager,
      `RO bootstrap proof handles differ from the live console reply: ${JSON.stringify({ sourceHandle, readHandle, writeHandle, consoleEventWrite: bootstrap.eventWrite, proofServiceManager: sm.export?.handle, consoleServiceManager: bootstrap.serviceManager })}`,
    );

    const calls = gate.calls ?? [];
    check(
      gate.verified === true && Array.isArray(gate.calls) && calls.length === RO_EVENT_STEPS.length &&
        calls.every((call, index) => call.operation === RO_EVENT_STEPS[index]![0] && call.result === RO_EVENT_STEPS[index]![1]),
      `RO bootstrap notifier event protocol differs: ${JSON.stringify(gate.calls)}`,
    );

    const timing = bootstrap.timing ?? {};
    check(typeof timing.preparedMs === "number" && typeof timing.executedMs === "number", "RO bootstrap timing is missing");
    build.timing["preparedMs"] = timing.preparedMs;
    build.timing["executedMs"] = timing.executedMs;
    build.detail["bootstrap"] = {
      status: bootstrap.status, terminal: bootstrap.terminal, frameBytes: bootstrap.frameBytes, tableBytes: bootstrap.tableBytes,
      packetBytes: bootstrap.packetBytes, loaderHandle: bootstrap.loaderHandle, workerHandles: bootstrap.workerHandles ?? [],
      serviceManager: bootstrap.serviceManager, pmShell: bootstrap.pmShell, eventWrite: bootstrap.eventWrite, timing, files,
    };
    build.detail["gate"] = {
      file: gateFile, verified: gate.verified, calls: gate.calls,
      observed: { sourceHandle, read: readHandle, write: writeHandle, consoleEventWrite: bootstrap.eventWrite, proofServiceManager: sm.export?.handle, consoleServiceManager: bootstrap.serviceManager },
    };
    build.detail["sm"] = { file: smFile, result: sm.program?.result ?? null, service: sm.service?.result ?? null, exportHandle: sm.export?.handle ?? null };
    build.detail["timing"] = timing;

    console.log(
      `ro-bootstrap-pre: status=1 terminal=success handles=${(bootstrap.workerHandles ?? []).length}` +
        ` timing.preparedMs=${timing.preparedMs.toFixed(1)} timing.executedMs=${timing.executedMs.toFixed(1)}` +
        ` eventSteps=${JSON.stringify(calls.map((call) => `${call.operation}:0x${Number(call.result).toString(16)}`))} gateFile=${gateFile}`,
    );
  });
}
