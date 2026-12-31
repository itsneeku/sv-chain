/**
 * One JSONL trace per run, always on, append-only, writing to `sv-chain/logs/`.
 * Every record keeps the same `{"rec": ...}` shape so old and new captures
 * read the same way, with a monotonic `dt_ms` offset from run start added so a
 * stalled run can be diagnosed from the file alone: the last record and its
 * timestamp tell you what finished last and when, without re-running anything.
 *
 * A singleton, not a value threaded through constructors: any package imports
 * `trace`/`beginOp`/`deadline` directly and the first call anywhere in the
 * process opens the file. This is deliberate — wiring logging into existing
 * code must not mean refactoring that code's constructors to accept a logger.
 */
import { appendFile, appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_DIR = fileURLToPath(new URL('../logs/', import.meta.url)); // sv-chain/logs

const WATCHDOG_CHECK_MS = 2_000;
const WATCHDOG_IDLE_MS = 10_000;

/** Thrown by `deadline()` on expiry. Says what it was waiting for and for how long — the one
 * thing tonight's silent hang did not. */
export class DeadlineExceeded extends Error {
  override readonly name = 'DeadlineExceeded';
  readonly what: string;
  readonly ms: number;
  constructor(what: string, ms: number) {
    super(`${what}: no result after ${ms}ms`);
    this.what = what;
    this.ms = ms;
  }
}

export interface TraceOptions {
  /** Where the trace file is written. Defaults to `sv-chain/logs/` (or `SV_CHAIN_TRACE_DIR`). */
  dir?: string;
  /** How long with nothing logged before the watchdog speaks up. Default 10000. */
  watchdogIdleMs?: number;
  /** How often the watchdog checks. Default 2000. */
  watchdogCheckMs?: number;
  /** Set false only in a test that wants its own process-exit handling. Default true. */
  installExitHandlers?: boolean;
}

export interface Tracer {
  readonly path: string;
  /** Appends one record. Never blocks the caller on disk I/O. */
  rec(fields: Record<string, unknown>): void;
  /** Marks an operation as outstanding; call the returned function when it finishes. Also what
   * the watchdog reports on when nothing has been logged in a while. */
  begin(what: string): () => void;
  /** Races `promise` against `ms`; rejects with `DeadlineExceeded` (naming `what`) on expiry. */
  deadline<T>(promise: Promise<T>, ms: number, what: string): Promise<T>;
  close(): Promise<void>;
}

const liveTracers = new Set<TracerImpl>();
let exitHandlersInstalled = false;

class TracerImpl implements Tracer {
  readonly path: string;
  private readonly startedAt = performance.now();
  private closed = false;
  private lastWriteAt = performance.now();
  private lastRec: string | undefined;
  private nextOpId = 1;
  private readonly outstanding = new Map<number, { what: string; startedAt: number }>();
  private readonly watchdogTimer: ReturnType<typeof setInterval> | undefined;

  constructor(options: TraceOptions) {
    const dir = options.dir ?? process.env['SV_CHAIN_TRACE_DIR'] ?? DEFAULT_DIR;
    mkdirSync(dir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    this.path = join(dir, `sv-chain-${stamp}-${process.pid}.jsonl`);
    this.rec({ rec: 'trace-start', pid: process.pid, argv: process.argv.slice(2) });

    const idleMs = options.watchdogIdleMs ?? WATCHDOG_IDLE_MS;
    const checkMs = options.watchdogCheckMs ?? WATCHDOG_CHECK_MS;
    this.watchdogTimer = setInterval(() => this.checkWatchdog(idleMs), checkMs);
    this.watchdogTimer.unref();

    liveTracers.add(this);
    if (options.installExitHandlers !== false) installExitHandlers();
  }

  rec(fields: Record<string, unknown>): void {
    if (this.closed) return;
    const now = performance.now();
    this.lastWriteAt = now;
    const tag = fields['rec'];
    if (typeof tag === 'string') this.lastRec = tag;
    const line = `${JSON.stringify({ ...fields, t: Date.now() / 1000, dt_ms: Math.round(now - this.startedAt) })}\n`;
    // Fire-and-forget: the radio/serve-loop path must never wait on disk I/O for a log line.
    appendFile(this.path, line, () => {});
  }

  begin(what: string): () => void {
    const id = this.nextOpId++;
    const startedAt = performance.now();
    this.outstanding.set(id, { what, startedAt });
    let ended = false;
    return () => {
      if (ended) return;
      ended = true;
      this.outstanding.delete(id);
      this.rec({ rec: 'op-end', op: what, ms: Math.round(performance.now() - startedAt) });
    };
  }

  async deadline<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
    const end = this.begin(what);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new DeadlineExceeded(what, ms)), ms);
    });
    try {
      return await Promise.race([promise, timeout]);
    } catch (err) {
      if (err instanceof DeadlineExceeded) this.rec({ rec: 'deadline-exceeded', op: what, ms });
      throw err;
    } finally {
      clearTimeout(timer);
      end();
    }
  }

  private checkWatchdog(idleMs: number): void {
    if (this.closed) return;
    const idle = performance.now() - this.lastWriteAt;
    if (idle < idleMs) return;
    const outstanding = [...this.outstanding.values()].map((o) => ({ what: o.what, ms: Math.round(performance.now() - o.startedAt) }));
    this.rec({ rec: 'watchdog', idleMs: Math.round(idle), outstanding });
  }

  /** What the exit line names: the trace file and the last thing this run did. */
  summaryLine(): string {
    return `trace: ${this.path} \u2014 last op: ${this.lastRec ?? '(none)'}`;
  }

  closeSync(reason: string, extra?: Record<string, unknown>): void {
    if (this.closed) return;
    this.closed = true;
    if (this.watchdogTimer) clearInterval(this.watchdogTimer);
    liveTracers.delete(this);
    const now = performance.now();
    const line = `${JSON.stringify({ rec: 'trace-end', reason, lastOp: this.lastRec, ...extra, t: Date.now() / 1000, dt_ms: Math.round(now - this.startedAt) })}\n`;
    try {
      appendFileSync(this.path, line);
    } catch {
      // best effort: the process is already on its way out
    }
  }

  async close(): Promise<void> {
    this.closeSync('close');
  }
}

function installExitHandlers(): void {
  if (exitHandlersInstalled) return;
  exitHandlersInstalled = true;

  let finished = false;
  const finish = (reason: string, extra?: Record<string, unknown>): void => {
    if (finished) return;
    finished = true;
    for (const tracer of [...liveTracers]) {
      tracer.closeSync(reason, extra);
      process.stderr.write(`[sv-chain] ${tracer.summaryLine()}\n`);
    }
  };

  process.on('exit', () => finish('exit'));
  process.on('SIGINT', () => {
    finish('SIGINT');
    process.exit(130);
  });
  process.on('SIGTERM', () => {
    finish('SIGTERM');
    process.exit(143);
  });
  process.on('uncaughtException', (err) => {
    finish('uncaughtException', { error: err instanceof Error ? (err.stack ?? err.message) : String(err) });
    process.exit(1);
  });
  process.on('unhandledRejection', (err) => {
    finish('unhandledRejection', { error: err instanceof Error ? (err.stack ?? err.message) : String(err) });
    process.exit(1);
  });
}

/** For tests, or anything that wants its own trace file instead of the shared singleton. */
export function createTracer(options: TraceOptions = {}): Tracer {
  return new TracerImpl(options);
}

let singleton: TracerImpl | undefined;
function defaultTracer(): TracerImpl {
  if (!singleton) singleton = new TracerImpl({});
  return singleton;
}

/** Appends one record to the run's trace. Always on — the first call in the process opens the file. */
export function trace(fields: Record<string, unknown>): void {
  defaultTracer().rec(fields);
}

/** Marks an operation outstanding until the returned function runs; see `Tracer.begin`. */
export function beginOp(what: string): () => void {
  return defaultTracer().begin(what);
}

/** See `Tracer.deadline`. */
export function deadline<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  return defaultTracer().deadline(promise, ms, what);
}

/** The path of the run's trace file. */
export function tracePath(): string {
  return defaultTracer().path;
}

/** Flushes and closes the default trace. Exit handlers call this automatically; a long-running
 * command that wants a clean close before doing something else may call it directly. */
export async function flushTrace(): Promise<void> {
  if (singleton) await singleton.close();
}

/** A stand-in for key material in a log call: a length, never bytes. Never pass `prod.keys`
 * contents, a derived key, or a password to `trace()`/`rec()` directly — pass this instead. */
export function redacted(bytes: Uint8Array): string {
  return `<${bytes.length}B>`;
}
