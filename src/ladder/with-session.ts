/**
 * The `connect → body → cleanup → verdict` shape every session-backed rung
 * shares, including the ordering that matters: the body's own error and a
 * cleanup error are both captured, but cleanup always runs, and a thread left
 * behind fails the rung without ever being retried or freed again.
 */
import type { RungContext, RungName, RungResult } from "./types.ts";

export const SESSION_BYTES = 0x3300000;

export interface SessionHandle {
  readonly base: number;
  readonly bytes: number;
  readonly memoryCapability: string | null;
  readonly handles: Set<number>;
  readonly threads: Set<unknown>;
  readonly rpc: Record<string, unknown>;
  cleanup(): Promise<void>;
  write(address: number, bytes: Buffer): Promise<void>;
  read(address: number, bytes: number): Promise<Buffer>;
  readOwned(address: number, bytes: number): Promise<Buffer>;
  readOwnedMany(ranges: ReadonlyArray<{ address: number; bytes: number }>): Promise<Buffer[]>;
  call(name: string, ...args: Array<number | bigint>): Promise<number>;
  ipc(label: string, handle: number, command: number, data?: Buffer, options?: Record<string, unknown>): Promise<{ result: number; data: Buffer; copies: readonly number[]; moves: readonly number[] }>;
  openService(name: string): Promise<number>;
  close(handle: number): Promise<void>;
  bulkUploads?: boolean;
  uploadThreshold?: number;
  affinityMasks?: { sdkMask?: unknown };
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function emptyRungResult(stage: RungName, started: number, error: string): RungResult {
  return { stage, passed: false, verdict: "FAIL", detail: {}, timing: { totalMs: Date.now() - started }, threadsRetained: false, cleanup: {}, error };
}

export interface CleanupRecord {
  readonly called: boolean;
  readonly freed: boolean;
  readonly unregistered: boolean;
  readonly handlesRemaining: number;
  readonly threads: readonly string[];
  readonly deferred: boolean;
  readonly cleanupError: string | null;
}

export type SessionBody<T> = (s: SessionHandle, live: Readonly<Record<string, unknown>>, detail: Record<string, unknown>) => Promise<T | false>;
export type VerifyCleanup = (cleanup: CleanupRecord) => void;

export async function withSession<T>(ctx: RungContext, stage: RungName, body: SessionBody<T>, verifyCleanup?: VerifyCleanup): Promise<RungResult> {
  const started = Date.now();
  const detail: Record<string, unknown> = {};

  const { connect } = ctx.requireRun("./switch2/memory/session.cjs") as { connect: (label: string, bytes: number) => Promise<{ s: SessionHandle; live: Record<string, unknown> }> };
  const label = `stage-${stage.replace(/[^a-z0-9-]/gi, "-")}-${Date.now()}`;
  let s: SessionHandle;
  let live: Record<string, unknown>;
  try {
    ({ s, live } = await connect(label, SESSION_BYTES));
  } catch (error) {
    return emptyRungResult(stage, started, errorText(error));
  }

  let bodyOk = false;
  let bodyError: unknown = null;
  try {
    bodyOk = (await body(s, live, detail)) !== false;
  } catch (error) {
    bodyError = error;
  }

  let cleanupError: unknown = null;
  try {
    await s.cleanup();
  } catch (error) {
    cleanupError = error;
  }
  const threads = [...s.threads].map(String);
  const threadsRetained = threads.length > 0;
  const cleanup = {
    called: true,
    freed: s.base === 0,
    unregistered: s.memoryCapability === null,
    handlesRemaining: s.handles.size,
    threads,
    deferred: threadsRetained,
    cleanupError: cleanupError ? errorText(cleanupError) : null,
  };

  let error: string | null = bodyError ? errorText(bodyError) : null;
  if (cleanupError) {
    const message = `cleanup failed: ${errorText(cleanupError)}`;
    error = error ? `${error}; ${message}` : message;
  }

  let passed = bodyOk && !bodyError && !cleanupError && !threadsRetained;
  if (passed && verifyCleanup) {
    try {
      verifyCleanup(cleanup);
    } catch (verifyError) {
      passed = false;
      const message = errorText(verifyError);
      error = error ? `${error}; ${message}` : message;
    }
  }

  const finalPassed = Boolean(passed && !error);
  return { stage, passed: finalPassed, verdict: finalPassed ? "PASS" : "FAIL", detail, timing: { totalMs: Date.now() - started }, threadsRetained, cleanup, error };
}

/** `ns2jb_stage.cjs`'s `sessionCleanupCheck`: the allocation must actually have been freed and unregistered, not just "cleanup ran". */
export const sessionCleanupCheck: VerifyCleanup = (cleanup) => {
  if (!cleanup.called || !cleanup.freed || !cleanup.unregistered || cleanup.handlesRemaining !== 0 || cleanup.threads.length !== 0) {
    throw new Error("session cleanup did not unregister and free the allocation");
  }
};
