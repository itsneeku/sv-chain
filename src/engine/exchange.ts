/**
 * The PC-side request/response loop: send a protocol-2 request's planned
 * datagram-B steps to the console over UDP, recover from a dropped ack or a
 * dropped reply, and reassemble the fragmented response. The fragment
 * planner is not here — that is `@sv-chain/serve`'s `planRequestSteps`.
 *
 * Covers Cut-1 (fast executor + pulls), Cut-2 (big-B chunk-loader + activate,
 * split across passes past `BIG_B_MAX_CALLS`) and resident-VM entries (one
 * `longjmp` record: a staged-and-verified RESUME context before the carrying
 * pass's executor/activate, and a barrier-confirmed lost-exec probe instead of
 * a bare timeout on that pass's frag0).
 */
import {
  buildBarrierDatagram,
  buildPullDatagram,
  buildResendB,
  DEFAULT_LOADER_WINDOW,
  FRAG_HEADER_BYTES,
  OUTPUT_OFFSET,
  parseFragmentEnvelope,
  planRequestSteps,
  readU64LEBig,
  RESUME_CTX_BYTES,
  RESUME_CTX_OFF,
  viewOf,
  type PlanStep,
} from "../serve/index.ts";
import { trace } from "../log.ts";
import { TransientError, CleanError, BoundaryError } from "./errors.ts";
import { runLoaderWindow, type LoaderWindowChunk } from "./loader-window.ts";
import type { UdpTransport } from "./udp.ts";

export interface ExchangeOptions {
  readonly P: number;
  readonly main: number;
  readonly sdk: number;
  readonly transport: UdpTransport;
  /** Only datagrams from this source port are accepted; everything else is a stray and is ignored, never an error. */
  readonly consolePort: number;
  /** Per-datagram wait, default 2000. */
  readonly responseTimeoutMs?: number;
  /** Resident-VM wait; must stay under 55000, the engine's own 60 s bridge ceiling. */
  readonly vmRequestTimeoutMs?: number;
  /** Whole-request wall clock, default 110000. */
  readonly requestTimeoutMs?: number;
  /** Bounded resends for an idempotent step (loader/pull/resend-B), default 2. */
  readonly maxResendRetries?: number;
  /**
   * How many plain loader-B chunks may be in flight at once, default
   * `DEFAULT_LOADER_WINDOW` (4). 1 is stop-and-wait: the loader-window sender
   * is not entered at all and the datagram stream is byte-for-byte what it was
   * before pipelining existed. Transport-only either way — see
   * `loader-window.ts`.
   */
  readonly loaderWindow?: number;
  /** Fixed for tests that need reproducible nonces; otherwise random per instance. */
  readonly nonceSeed?: number;
}

export interface ExchangeStats {
  requestsServed: number;
  resendsSent: number;
  execProbes: number;
  probeRecoveries: number;
  ignoredDatagrams: number;
  rejectedDatagrams: number;
  stopPacketsSeen: number;
  /** Loader chunks resent because their ack never came (also counted in `resendsSent`). */
  loaderResends: number;
  /** Loader runs sent with more than one chunk in flight. 0 at W=1. */
  loaderWindowsRun: number;
}

/** -> a fresh 32-bit nonce, 0 excluded (0 is reserved: "no request yet"). */
function randomNonce(): number {
  let value = 0;
  while (value === 0) value = Math.floor(Math.random() * 0x1_0000_0000);
  return value;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * One exchange's worth of state: the request/response loop for a single
 * protocol-2 request packet. Construct a fresh `ConsoleExchange` per engine
 * connection (it is not reentrant — only one request is ever in flight at a
 * time, matching the engine's own `NativeClient.queue` serialization).
 */
export class ConsoleExchange {
  readonly #P: number;
  readonly #main: number;
  readonly #sdk: number;
  readonly #transport: UdpTransport;
  readonly #consolePort: number;
  readonly #responseTimeoutMs: number;
  readonly #vmRequestTimeoutMs: number;
  readonly #requestTimeoutMs: number;
  readonly #maxResendRetries: number;
  readonly #loaderWindow: number;
  #nonceCounter: number;
  #barrierCounter = 0;
  #exchangeSeq = 0;
  readonly stats: ExchangeStats = {
    requestsServed: 0,
    resendsSent: 0,
    execProbes: 0,
    probeRecoveries: 0,
    ignoredDatagrams: 0,
    rejectedDatagrams: 0,
    stopPacketsSeen: 0,
    loaderResends: 0,
    loaderWindowsRun: 0,
  };

  constructor(options: ExchangeOptions) {
    this.#P = options.P;
    this.#main = options.main;
    this.#sdk = options.sdk;
    this.#transport = options.transport;
    this.#consolePort = options.consolePort;
    this.#responseTimeoutMs = options.responseTimeoutMs ?? 2000;
    this.#requestTimeoutMs = options.requestTimeoutMs ?? 110_000;
    this.#maxResendRetries = options.maxResendRetries ?? 2;
    if (this.#maxResendRetries < 0) throw new RangeError("maxResendRetries must be >= 0");
    if (this.#requestTimeoutMs <= 0) throw new RangeError("requestTimeoutMs must be > 0");
    const vmTimeout = options.vmRequestTimeoutMs ?? 50_000;
    if (!(vmTimeout > 0 && vmTimeout < 55_000)) {
      throw new RangeError("vmRequestTimeoutMs must be 0 < v < 55000 (the engine's 60s bridge ceiling)");
    }
    this.#vmRequestTimeoutMs = vmTimeout;
    const loaderWindow = options.loaderWindow ?? DEFAULT_LOADER_WINDOW;
    if (!Number.isInteger(loaderWindow) || loaderWindow < 1) {
      throw new RangeError(`loaderWindow must be an integer >= 1 (1 = stop-and-wait), not ${options.loaderWindow}`);
    }
    this.#loaderWindow = loaderWindow;
    this.#nonceCounter = options.nonceSeed ?? randomNonce();
    // So two runs can be compared from their capture files rather than a
    // stopwatch: this names the window every `exchange-done` below was timed
    // under: measurements belong in the capture file, not only on stdout.
    trace({
      rec: "exchange-config",
      loaderWindow: this.#loaderWindow,
      responseTimeoutMs: this.#responseTimeoutMs,
      requestTimeoutMs: this.#requestTimeoutMs,
      vmRequestTimeoutMs: this.#vmRequestTimeoutMs,
      maxResendRetries: this.#maxResendRetries,
      consolePort: this.#consolePort,
    });
  }

  /** The loader window actually in force, after option defaults. */
  get loaderWindow(): number {
    return this.#loaderWindow;
  }

  #nextNonce(): number {
    this.#nonceCounter = (this.#nonceCounter + 1) >>> 0;
    if (this.#nonceCounter === 0) this.#nonceCounter = 1;
    return this.#nonceCounter;
  }

  /** Wait up to `timeoutMs` (clamped to `deadline`) for a datagram of exactly `expectedLen` bytes from the console port; anything else is ignored and the wait continues. */
  async #waitExact(expectedLen: number, timeoutMs: number, deadline: number): Promise<Uint8Array | null> {
    for (;;) {
      const budget = Math.min(timeoutMs, deadline - Date.now());
      if (budget <= 0) return null;
      const datagram = await this.#transport.recv(budget);
      if (datagram === null) return null;
      if (datagram.port !== this.#consolePort) {
        this.stats.ignoredDatagrams++;
        continue;
      }
      if (datagram.data.length !== expectedLen) {
        this.stats.ignoredDatagrams++;
        continue;
      }
      return datagram.data;
    }
  }

  /** As `#waitExact`, but also requires an 8-byte payload equal to `tag`. */
  async #waitAck(tag: bigint, timeoutMs: number, deadline: number): Promise<boolean> {
    for (;;) {
      const budget = Math.min(timeoutMs, deadline - Date.now());
      if (budget <= 0) return false;
      const datagram = await this.#transport.recv(budget);
      if (datagram === null) return false;
      if (datagram.port !== this.#consolePort || datagram.data.length !== 8) {
        this.stats.ignoredDatagrams++;
        continue;
      }
      if (readU64LEBig(viewOf(datagram.data), 0) !== tag) {
        this.stats.rejectedDatagrams++;
        continue;
      }
      return true;
    }
  }

  /** As `#waitExact`, but also requires a parseable fragment envelope matching `nonce`/`total`/`index`. */
  async #waitFragment(nonce: number, total: number, index: number, payloadLen: number, timeoutMs: number, deadline: number): Promise<Uint8Array | null> {
    const expectedLen = 16 + payloadLen;
    for (;;) {
      const budget = Math.min(timeoutMs, deadline - Date.now());
      if (budget <= 0) return null;
      const datagram = await this.#transport.recv(budget);
      if (datagram === null) return null;
      if (datagram.port !== this.#consolePort || datagram.data.length !== expectedLen) {
        this.stats.ignoredDatagrams++;
        continue;
      }
      let envelope;
      try {
        envelope = parseFragmentEnvelope(datagram.data);
      } catch {
        this.stats.rejectedDatagrams++;
        continue;
      }
      if (envelope.nonce !== nonce || envelope.total !== total || envelope.index !== index) {
        this.stats.rejectedDatagrams++;
        continue;
      }
      return datagram.data;
    }
  }

  /**
   * The lost-exec probe: a pull-B[0] never rewrites the
   * envelope's magic/nonce word, so its reply reveals whether the frag0
   * datagram's records already ran. Returns `"current"` with the probe's own
   * payload (already the answer — no resend needed), `"stale"` (never ran,
   * safe to resend), or `"none"` (undeterminable; fatal).
   */
  async #probeExecuted(nonce: number, total: number, frag0Len: number, deadline: number): Promise<{ outcome: "current"; payload: Uint8Array } | { outcome: "stale" | "none" }> {
    this.stats.execProbes++;
    const probe = buildPullDatagram(this.#P, this.#main, this.#sdk, nonce, total, 0, 0, frag0Len);
    for (let attempt = 0; attempt <= this.#maxResendRetries; attempt++) {
      await this.#transport.send(probe);
      const reply = await this.#waitExact(16 + frag0Len, this.#responseTimeoutMs, deadline);
      if (reply === null) continue;
      let envelope;
      try {
        envelope = parseFragmentEnvelope(reply);
      } catch {
        return { outcome: "stale" };
      }
      if (envelope.nonce === nonce) {
        this.stats.probeRecoveries++;
        return { outcome: "current", payload: reply };
      }
      return { outcome: "stale" };
    }
    return { outcome: "none" };
  }

  async #runIdempotentStep(step: PlanStep, deadline: number): Promise<Uint8Array> {
    await this.#transport.send(step.datagram);
    for (let attempt = 0; attempt <= step.retries; attempt++) {
      let reply: Uint8Array | null;
      if (step.kind === "pull") {
        const { nonce, total, fragIndex, flen } = step.extra as { nonce: number; total: number; fragIndex: number; flen: number };
        reply = await this.#waitFragment(nonce, total, fragIndex, flen, this.#responseTimeoutMs, deadline);
      } else {
        const tag = step.extra["ackTag"] as bigint;
        const ok = await this.#waitAck(tag, this.#responseTimeoutMs, deadline);
        reply = ok ? new Uint8Array(0) : null;
      }
      if (reply !== null) {
        if (attempt > 0) this.stats.resendsSent++;
        return reply;
      }
      if (attempt < step.retries) await this.#transport.send(step.datagram);
    }
    const nonce = step.extra["nonce"];
    const seq = step.extra["chunkSeq"] ?? step.extra["fragIndex"];
    throw new TransientError(
      `${step.label}: no reply after ${step.retries} resend(s) ` +
        `(nonce=${typeof nonce === "number" ? `0x${nonce.toString(16)}` : "?"}, seq=${seq ?? "?"}, ` +
        `each wait up to ${this.#responseTimeoutMs}ms)`,
    );
  }

  /**
   * Send one run of contiguous plain loader-B steps with up to
   * `loaderWindow` chunks in flight (`loader-window.ts`). Only ever called
   * with steps the planner tagged into the same `loaderWindowGroup`, and only
   * when the window is > 1 and the run holds more than one step — so at W=1
   * this is dead code and the datagram stream is unchanged.
   */
  async #runLoaderWindowGroup(group: readonly PlanStep[], deadline: number): Promise<void> {
    const chunks: LoaderWindowChunk[] = group.map((step) => ({
      datagram: step.datagram,
      ackTag: step.extra["ackTag"] as bigint,
      seq: (step.extra["chunkSeq"] as number) ?? -1,
      label: step.label,
      maxResends: step.retries,
    }));
    const started = performance.now();
    const result = await runLoaderWindow(chunks, {
      transport: this.#transport,
      consolePort: this.#consolePort,
      window: this.#loaderWindow,
      responseTimeoutMs: this.#responseTimeoutMs,
      deadline,
      onIgnored: () => this.stats.ignoredDatagrams++,
      onRejected: () => this.stats.rejectedDatagrams++,
      onResend: () => {
        this.stats.resendsSent++;
        this.stats.loaderResends++;
      },
    });
    this.stats.loaderWindowsRun++;
    trace({
      rec: "loader-window",
      seq: this.#exchangeSeq,
      chunks: chunks.length,
      window: result.effectiveWindow,
      sent: result.sent,
      resends: result.resends,
      drained: result.drained,
      ms: Math.round(performance.now() - started),
    });
  }

  /**
   * Intermediate Cut-2 activate pass: expects an 8-B completion ack. Records
   * in an activate pass execute exactly once, so this step is sent once and
   * NEVER resent on timeout — there is no envelope probe for an intermediate
   * pass (only the final pass writes the envelope); the only safe reaction to
   * an unanswered ack is to stop (the console's state is unknown).
   */
  async #runActivateAck(step: PlanStep, deadline: number): Promise<void> {
    const tag = step.extra["ackTag"] as bigint | undefined;
    if (tag === undefined) {
      throw new Error(`internal: ${step.label} is missing ackTag for its intermediate completion ack`);
    }
    await this.#transport.send(step.datagram);
    const timeoutMs = step.residentVm ? this.#vmRequestTimeoutMs : this.#responseTimeoutMs;
    const ok = await this.#waitAck(tag, timeoutMs, deadline);
    if (!ok) {
      throw new BoundaryError(
        `${step.label}: intermediate activate pass ack timed out after ${timeoutMs}ms (not resent: records execute ` +
          `exactly once and no envelope probe exists for an intermediate pass; want ack 0x${tag.toString(16)}; ` +
          "the console's state is now unknown)",
      );
    }
  }

  /**
   * Prove the worker is back in WAIT after a resident-VM timeout. Only a barrier ack proves the resident core has
   * returned and the worker is serving datagrams again; if it never arrives,
   * fail loud (BoundaryError) rather than probe/resend into a still-running
   * core.
   */
  async #barrierAfterVmTimeout(deadline: number): Promise<void> {
    this.#barrierCounter = (this.#barrierCounter + 1) >>> 0;
    // Low 32 bits 0xB8B8B8B8 are above every reserved chunk-seq/ack-seq range,
    // so this tag can never collide with a loader/resume/exec-pass ack.
    const tag = (BigInt(this.#barrierCounter) << 32n) | 0xb8b8b8b8n;
    const datagram = buildBarrierDatagram(this.#P, this.#main, this.#sdk, tag);
    for (let attempt = 0; ; attempt++) {
      await this.#transport.send(datagram);
      const ok = await this.#waitAck(tag, this.#responseTimeoutMs, deadline);
      if (ok) return;
      if (attempt >= this.#maxResendRetries) {
        throw new BoundaryError(
          `resident-VM barrier-B ack timed out after ${attempt} resend(s) (worker not proven back in WAIT; ` +
            `refusing to send a lost-exec probe or resend into a possibly still-running resident core)`,
        );
      }
      this.stats.resendsSent++;
    }
  }

  /** The one non-idempotent step: the frag0-carrying executor/final-activate. Resent only once the lost-exec probe proves it never ran. */
  async #runFinalStep(step: PlanStep, nonce: number, total: number, deadline: number): Promise<Uint8Array> {
    const frag0Len = (step.extra["frag0Len"] as number) ?? (step.extra["responseLen"] as number);
    if (step.residentVm) return this.#runFinalStepResidentVm(step, nonce, total, frag0Len, deadline);

    await this.#transport.send(step.datagram);
    let reply = await this.#waitFragment(nonce, total, 0, frag0Len, this.#responseTimeoutMs, deadline);
    if (reply !== null) return reply;

    for (let attempt = 0; attempt <= this.#maxResendRetries; attempt++) {
      const probe = await this.#probeExecuted(nonce, total, frag0Len, deadline);
      if (probe.outcome === "current") return probe.payload;
      if (probe.outcome === "none") {
        throw new TransientError(
          `${step.label}: lost-exec probe found neither a reply nor proof of execution ` +
            `(nonce=0x${nonce.toString(16)}, total=${total}, probe attempt ${attempt + 1}/${this.#maxResendRetries + 1}, ` +
            `${this.#maxResendRetries + 1} probe resend(s) each up to ${this.#responseTimeoutMs}ms)`,
        );
      }
      // "stale": never ran, safe to resend.
      await this.#transport.send(step.datagram);
      this.stats.resendsSent++;
      reply = await this.#waitFragment(nonce, total, 0, frag0Len, this.#responseTimeoutMs, deadline);
      if (reply !== null) return reply;
    }
    throw new TransientError(`${step.label}: exhausted resends after repeated lost-exec probes (nonce=0x${nonce.toString(16)}, total=${total}, ${this.#maxResendRetries + 1} attempt(s))`);
  }

  /**
   * Resident-VM final pass, with barrier+probe recovery. The
   * resident core runs on the worker thread and the worker is NOT in Recv
   * until it returns, so a bare frag0 timeout proves nothing: first confirm
   * with a barrier-B that the worker is back in WAIT, THEN probe. A lost
   * frag0 then recovers the already-computed response (probe nonce current)
   * without re-executing; a lost activate (probe nonce stale) is safe to
   * resend once WAIT is proven.
   */
  async #runFinalStepResidentVm(step: PlanStep, nonce: number, total: number, frag0Len: number, deadline: number): Promise<Uint8Array> {
    for (let attempt = 0; ; attempt++) {
      await this.#transport.send(step.datagram);
      const reply = await this.#waitFragment(nonce, total, 0, frag0Len, this.#vmRequestTimeoutMs, deadline);
      if (reply !== null) return reply;
      await this.#barrierAfterVmTimeout(deadline);
      const probe = await this.#probeExecuted(nonce, total, frag0Len, deadline);
      if (probe.outcome === "current") return probe.payload;
      if (probe.outcome === "none") {
        throw new TransientError(
          `${step.label}: resident-VM executor response timed out and the lost-exec probe got no response after ` +
            `barrier-B confirmed WAIT (nonce=0x${nonce.toString(16)}, total=${total})`,
        );
      }
      // "stale": the activate never ran (barrier-B proved the worker is back
      // in WAIT), so resending it is safe.
      if (attempt >= this.#maxResendRetries) {
        throw new TransientError(
          `${step.label}: resident-VM executor response timed out after ${attempt} resend(s) (probe nonce stale, ` +
            `nonce=0x${nonce.toString(16)}, total=${total})`,
        );
      }
      this.stats.resendsSent++;
    }
  }

  /** The legacy Milestone-A combined shape: on a response timeout, ask for a replay via resend-B rather than re-executing (it may have already run). */
  async #runCombinedStep(step: PlanStep, deadline: number): Promise<Uint8Array> {
    await this.#transport.send(step.datagram);
    let reply = await this.#waitExact(step.expectedLen, this.#responseTimeoutMs, deadline);
    if (reply !== null) return reply;
    const resend = buildResendB(this.#P, this.#main, this.#sdk, step.expectedLen);
    for (let attempt = 0; attempt < this.#maxResendRetries; attempt++) {
      await this.#transport.send(resend);
      this.stats.resendsSent++;
      reply = await this.#waitExact(step.expectedLen, this.#responseTimeoutMs, deadline);
      if (reply !== null) return reply;
    }
    throw new TransientError(
      `${step.label}: console did not reply, and resend-B recovery was exhausted ` +
        `(expectedLen=${step.expectedLen}B, 1 initial + ${this.#maxResendRetries} resend-B attempt(s), each up to ${this.#responseTimeoutMs}ms)`,
    );
  }

  /**
   * Fail-closed read-back of the staged RESUME context before any
   * resident-VM executor/activate of this pass is sent. Peeks P+RESUME_CTX_OFF
   * through the ordinary pull-B mechanism (source offset = RESUME_CTX_OFF -
   * OUTPUT_OFFSET) and compares it byte-for-byte with what the PC staged; ENV
   * word0 (magic+nonce) is whatever the last executor left there — possibly
   * stale or uninitialised — so only the source port, exact datagram length
   * and payload are checked, never the envelope header. Any mismatch raises
   * BEFORE the executor is ever sent.
   */
  async #verifyResumeSlot(step: PlanStep, deadline: number): Promise<void> {
    const expected = step.resumeBytes;
    if (expected === null) throw new Error(`internal: ${step.label} has no resumeBytes to verify`);
    if (expected.length !== RESUME_CTX_BYTES) {
      throw new Error(`internal: ${step.label} staged ${expected.length}B, expected RESUME_CTX_BYTES=${RESUME_CTX_BYTES}B`);
    }
    const outOff = RESUME_CTX_OFF - OUTPUT_OFFSET;
    const datagram = buildPullDatagram(this.#P, this.#main, this.#sdk, 0, 1, 0, outOff, RESUME_CTX_BYTES);
    const expectedDgramLen = FRAG_HEADER_BYTES + RESUME_CTX_BYTES;
    for (let attempt = 0; ; attempt++) {
      await this.#transport.send(datagram);
      const raw = await this.#waitExact(expectedDgramLen, this.#responseTimeoutMs, deadline);
      if (raw !== null) {
        const staged = raw.subarray(FRAG_HEADER_BYTES);
        if (!bytesEqual(staged, expected)) {
          throw new CleanError(
            `${step.label}: staged resume context read-back mismatch at P+0x${RESUME_CTX_OFF.toString(16)} ` + `(refusing to send the executor — nothing has run)`,
          );
        }
        return;
      }
      if (attempt >= this.#maxResendRetries) {
        throw new TransientError(`${step.label}: resume-context read-back timed out after ${attempt} resend(s) (refusing to send the executor)`);
      }
      this.stats.resendsSent++;
    }
  }

  /**
   * Run one protocol-2 request to completion and return the exact response
   * bytes, or `null` for a stop packet (count=0; nothing is sent, nothing is
   * expected back).
   */
  async exchange(requestBytes: Uint8Array): Promise<Uint8Array | null> {
    const nonce = this.#nextNonce();
    const seq = ++this.#exchangeSeq;
    const started = performance.now();
    trace({ rec: "exchange", seq, nonce, bytes: requestBytes.length });
    try {
      return await this.#exchangeInner(requestBytes, nonce);
    } catch (err) {
      trace({ rec: "exchange-error", seq, nonce, ms: Math.round(performance.now() - started), error: err instanceof Error ? err.message : String(err) });
      throw err;
    } finally {
      // `w` and `ms` together are what makes a W=1 run and a W=4 run
      // comparable straight from two capture files.
      trace({ rec: "exchange-done", seq, nonce, ms: Math.round(performance.now() - started), w: this.#loaderWindow, bytes: requestBytes.length });
    }
  }

  async #exchangeInner(requestBytes: Uint8Array, nonce: number): Promise<Uint8Array | null> {
    const steps = planRequestSteps(this.#P, this.#main, this.#sdk, requestBytes, { nonce });
    if (steps.length === 0) {
      this.stats.stopPacketsSeen++;
      return null;
    }
    const deadline = Date.now() + this.#requestTimeoutMs;
    if (steps.length === 1 && steps[0]!.kind === "combined") {
      const response = await this.#runCombinedStep(steps[0]!, deadline);
      this.stats.requestsServed++;
      return response;
    }
    const finalStep = steps.find((s) => s.finalFrag0);
    if (!finalStep) throw new Error("internal: plan has no combined step and no finalFrag0 step");

    const total = fragmentCount(finalStep);
    const fragments = new Map<number, Uint8Array>();
    // Steps run in the planner's own order (loaders, then any resume-context
    // verification, then the frag0-carrying executor/activate, then outbound
    // pulls) — a pull reads the envelope the executor writes, so it must
    // never run before it; a resume_loader's verification must never run
    // after its pass's executor/activate.
    for (let index = 0; index < steps.length; ) {
      const step = steps[index]!;
      if (step === finalStep) {
        const frag0Reply = await this.#runFinalStep(finalStep, nonce, total, deadline);
        const frag0 = parseFragmentEnvelope(frag0Reply);
        fragments.set(0, frag0.payload);
      } else if (step.kind === "pull") {
        const reply = await this.#runIdempotentStep(step, deadline);
        const envelope = parseFragmentEnvelope(reply);
        fragments.set(envelope.index, envelope.payload);
      } else if (step.kind === "resume_loader" || step.resumeContext) {
        await this.#runIdempotentStep(step, deadline);
        await this.#verifyResumeSlot(step, deadline);
      } else if (step.kind === "activate") {
        await this.#runActivateAck(step, deadline);
      } else if (step.kind === "loader" && this.#loaderWindow > 1) {
        // A plain loader-B, with pipelining on: take the whole contiguous run
        // the planner tagged (same group, same executor pass) and send it with
        // up to W outstanding. The run ends at the first step that is not a
        // plain loader, so the resume loader / executor / activate / pull that
        // follows still waits for everything before it to be acked.
        const end = this.#loaderRunEnd(steps, index);
        if (end - index === 1) {
          await this.#runIdempotentStep(step, deadline);
        } else {
          await this.#runLoaderWindowGroup(steps.slice(index, end), deadline);
          index = end;
          continue;
        }
      } else {
        await this.#runIdempotentStep(step, deadline);
      }
      index++;
    }

    const parts: Uint8Array[] = [];
    for (let i = 0; i < total; i++) {
      const part = fragments.get(i);
      if (!part) throw new Error(`internal: missing fragment ${i}/${total}`);
      parts.push(part);
    }
    const response = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
      response.set(part, offset);
      offset += part.length;
    }
    this.stats.requestsServed++;
    return response;
  }

  /**
   * One past the last step of the pipelinable loader run starting at `start`.
   * A run ends at anything that is not a plain loader-B (a resume loader, an
   * executor, an activate, a pull), at a change of `loaderWindowGroup`, and at
   * a change of executor pass — a later pass's chunks must not be loaded while
   * an earlier pass's activate has not yet run.
   */
  #loaderRunEnd(steps: readonly PlanStep[], start: number): number {
    const first = steps[start]!;
    const group = first.loaderWindowGroup;
    // An untagged loader is not one the planner vouched for as plain and
    // idempotent, so it is sent on its own.
    if (group === undefined) return start + 1;
    let end = start + 1;
    while (end < steps.length) {
      const next = steps[end]!;
      if (next.kind !== "loader" || next.resumeContext === true) break;
      if (next.loaderWindowGroup !== group) break;
      if (next.execPassIndex !== first.execPassIndex) break;
      end++;
    }
    return end;
  }

  async close(): Promise<void> {
    await this.#transport.close();
  }
}

function fragmentCount(finalStep: PlanStep): number {
  return finalStep.extra["total"] as number;
}
