/**
 * R0 — ro-preflight: the only RO rung that needs no acquisition at all, and
 * the cheapest place to find out that a Violet re-pin is wrong.
 *
 * It proves three things against the live console: the RO-path svc wrappers
 * are byte-for-byte what we pinned, the `ro/control.cjs` scan window
 * still holds exactly one event-signal and one event-clear pattern at the
 * offsets the engine scans for, and the *stock* `ldr:ro` answers Initialize
 * before anything is replaced.
 *
 * The offsets below are not in `@sv-chain/violet` because that file is
 * generated from the Python ROP builders, which never touch the RO path.
 */
import { trace } from "../../log.ts";
import type { RungContext, RungResult } from "../types.ts";
import { check, errorText, THREADS_RETAINED_LINE } from "../ro/support.ts";

/** The five unique RO svc wrappers, verified through the engine's own `Session.verifyCodeMany`. */
export const RO_SVC_UNIQUE: ReadonlyArray<{ label: string; offset: number; bytes: string }> = [
  { label: "RO cancel", offset: 0x3cd8f0, bytes: "210300d4c0035fd6" },
  { label: "RO wait", offset: 0x3cd8d8, bytes: "e00f1ff8010300d4e20340f9410000b9ff430091c0035fd6" },
  { label: "RO threadId", offset: 0x3cd958, bytes: "e00f1ff8a10400d4e20340f9410000f9ff430091c0035fd6" },
  { label: "RO event-clear", offset: 0x3cd898, bytes: "410200d4c0035fd6" },
  { label: "RO event-signal", offset: 0x3cd890, bytes: "210200d4c0035fd6" },
];
/** `ro/control.cjs:12-15`'s scan base and its 0x120-byte window. */
export const RO_SCAN_BASE = 0x3cd7d8;
export const RO_SCAN_BYTES = 0x120;
export const RO_SCAN_SIGNAL = { offset: 0xb8, bytes: "210200d4c0035fd6" };
export const RO_SCAN_CLEAR = { offset: 0xc0, bytes: "410200d4c0035fd6" };
/** `ro/control.cjs:143-145`'s wait-zero wrapper — the same `svc 0x18` stub as "RO wait". */
const RO_WAIT_ZERO_OFFSET = 0x3cd8d8;

const PREFLIGHT_SESSION_BYTES = 0x10000;

interface PreflightSession {
  base: number;
  memoryCapability: string | null;
  handles: Set<number>;
  threads: Set<unknown>;
  initialize(): Promise<void>;
  verifyCodeMany(entries: ReadonlyArray<{ expected: unknown; label: string }>, copier: unknown): Promise<unknown>;
  read(address: number, bytes: number): Promise<Buffer>;
  cleanup(): Promise<void>;
}

export async function runRoPreflight(ctx: RungContext): Promise<RungResult> {
  const started = Date.now();
  const detail: Record<string, unknown> = {};
  let error: string | null = null;
  let session: PreflightSession | null = null;
  let cleanup: Record<string, unknown> = { called: false, reason: "Session was not created" };
  let threadsRetained = false;

  trace({ rec: "rung-start", stage: "ro-preflight" });
  try {
    const { Session, live } = ctx.requireRun("./switch2/app/session.cjs") as { Session: new (label: string, bytes: number) => PreflightSession; live: Record<string, unknown> };
    const worker = ctx.requireRun("./switch2/app/worker.cjs") as { code: { memcpy: unknown } };
    session = new Session("ro-preflight", PREFLIGHT_SESSION_BYTES);
    await session.initialize();

    await session.verifyCodeMany(RO_SVC_UNIQUE.map((item) => ({ expected: item, label: item.label })), worker.code.memcpy);
    const wrappers: Array<Record<string, unknown>> = RO_SVC_UNIQUE.map((item) => ({ label: item.label, offset: `0x${item.offset.toString(16)}`, bytes: item.bytes, verified: true }));
    // `bootstrap-worker.cjs:65` waits at the same 0x3cd8d8 wrapper.
    wrappers.push({ label: "RO wait (bootstrap)", offset: "0x3cd8d8", bytes: RO_SVC_UNIQUE[1]!.bytes, verified: true });

    const sdk = Number(live["sdk"]);
    const window = await session.read(sdk + RO_SCAN_BASE, RO_SCAN_BYTES);
    const signal = Buffer.from(RO_SCAN_SIGNAL.bytes, "hex");
    const clear = Buffer.from(RO_SCAN_CLEAR.bytes, "hex");
    // Exactly one occurrence each: the engine scans this window, so a second
    // match would make its choice ambiguous.
    check(window.indexOf(signal) === RO_SCAN_SIGNAL.offset && window.lastIndexOf(signal) === RO_SCAN_SIGNAL.offset, "RO scan window event-signal pattern differs");
    check(window.indexOf(clear) === RO_SCAN_CLEAR.offset && window.lastIndexOf(clear) === RO_SCAN_CLEAR.offset, "RO scan window event-clear pattern differs");
    wrappers.push({ label: "RO event scan window", offset: `0x${RO_SCAN_BASE.toString(16)}`, bytes: `0x${RO_SCAN_BYTES.toString(16)}`, signalOffset: RO_SCAN_SIGNAL.offset, clearOffset: RO_SCAN_CLEAR.offset, verified: true });

    const waitZero = Buffer.from(RO_SVC_UNIQUE[1]!.bytes, "hex");
    const waitZeroRead = await session.read(sdk + RO_WAIT_ZERO_OFFSET, waitZero.length);
    check(waitZeroRead.equals(waitZero), "RO wait-zero wrapper differs");
    wrappers.push({ label: "RO wait-zero", offset: `0x${RO_WAIT_ZERO_OFFSET.toString(16)}`, bytes: RO_SVC_UNIQUE[1]!.bytes, verified: true });

    detail["workerCodeVerified"] = true;
    detail["svcWrappers"] = wrappers;

    const ready = await (ctx.requireRun("./switch2/ro/ready.cjs") as { main: () => Promise<{ ready?: boolean }> }).main();
    check(ready && ready.ready === true, "Stock ldr:ro Initialize did not succeed");
    detail["ready"] = ready;
    console.log(`ro-preflight: svcWrappers=${wrappers.length} verified wait-zero + scan-window(+0xb8/+0xc0) ldr:ro Initialize=0`);
  } catch (rawError) {
    error = errorText(rawError);
  }

  if (session) {
    let cleanupError: unknown = null;
    try {
      await session.cleanup();
    } catch (rawError) {
      cleanupError = rawError;
    }
    threadsRetained = session.threads.size > 0;
    cleanup = {
      called: true,
      freed: session.base === 0,
      unregistered: session.memoryCapability === null,
      handlesRemaining: session.handles.size,
      threads: [...session.threads].map(String),
      deferred: threadsRetained,
      cleanupError: cleanupError ? errorText(cleanupError) : null,
    };
    if (cleanupError) error = `cleanup failed: ${errorText(cleanupError)}`;
    if (threadsRetained) console.log(THREADS_RETAINED_LINE);
  }

  const clean = cleanup["called"] === true && cleanup["freed"] === true && cleanup["unregistered"] === true && cleanup["handlesRemaining"] === 0 && (cleanup["threads"] as string[] | undefined)?.length === 0 && !cleanup["cleanupError"];
  const passed = !error && clean;
  trace({ rec: "rung-end", stage: "ro-preflight", verdict: passed ? "PASS" : "FAIL", ms: Date.now() - started, error });
  return { stage: "ro-preflight", passed, verdict: passed ? "PASS" : "FAIL", detail, timing: { totalMs: Date.now() - started }, threadsRetained, cleanup, error };
}
