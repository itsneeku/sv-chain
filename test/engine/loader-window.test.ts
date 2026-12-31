// Loader-B pipelining (W>1).
//
// Three things are checked here, in the order they matter:
//   1. W=1 sends exactly the planner's datagrams, one at a time, in the
//      planner's order — the safety net the whole change rests on.
//   2. W>1 pipelines, tolerates out-of-order and duplicate acks and ack loss,
//      and resends only the chunks still missing.
//   3. A fuzz loop over W in {2,4,8} with random loss, reorder, duplication
//      and ack loss leaves no gap (every chunk reaches the console) and no
//      double execution (no chunk is ever sent again after its ack arrived).
//
// The fake transport in part 3 starts in the worst case: its
// receive queue already holds junk before the first send — a stale 8-byte ack
// for a tag nobody is waiting for, a datagram from the wrong source port and
// one of the wrong length — and half the trials give it no `drain()` at all,
// so the bounded zero-timeout drain path is exercised too.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { ConsoleExchange, MockConsole, NodeUdpTransport, TransientError, runLoaderWindow, type LoaderWindowChunk, type UdpDatagram, type UdpTransport } from "../../src/engine/index.ts";
import { planRequestSteps, type PlanStep } from "../../src/serve/index.ts";

const nativeRequire = createRequire(new URL("../../ns2jb/engine/", import.meta.url).pathname);
const { requestPacket, callRecord } = nativeRequire("./lib/native.cjs") as {
  requestPacket: (records: Buffer[], data: Buffer, outputBytes: number) => Uint8Array;
  callRecord: (base: number, offset: number, args: number[]) => Buffer;
};

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;
const MAIN_G_RET = 0x160;
const CONSOLE_PORT = 34567;
const TEST_TIMEOUT_MS = 30_000;

/** A Cut-2 request big enough to need several loader chunks and several outbound pulls. */
function bigRequest(count = 60, outputBytes = 4096): Uint8Array {
  const records: Buffer[] = [];
  for (let i = 0; i < count; i++) records.push(callRecord(MAIN, MAIN_G_RET, [0x77000000 + i, 0, 0, 0]));
  return requestPacket(records, Buffer.alloc(0), outputBytes);
}

function hex(data: Uint8Array): string {
  return Buffer.from(data).toString("hex");
}

function readU64LE(data: Uint8Array, offset: number): bigint {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(offset, true);
}

function ackDatagram(tag: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, tag, true);
  return buf;
}

function chunkOf(step: PlanStep): LoaderWindowChunk {
  return { datagram: step.datagram, ackTag: step.extra["ackTag"] as bigint, seq: step.extra["chunkSeq"] as number, label: step.label, maxResends: step.retries };
}

// ---------------------------------------------------------------------------
// 1 + 2: end to end against the real MockConsole, over a recording transport.
// ---------------------------------------------------------------------------

/** Records every datagram sent, and can swallow the first send of chosen datagrams (chunk loss). */
class RecordingTransport implements UdpTransport {
  readonly sent: Uint8Array[] = [];
  readonly dropFirstSendOf = new Set<string>();
  readonly #inner: UdpTransport;
  /** Highest number of sends with no intervening receive — how deep the pipelining actually went. */
  maxSendsBeforeRecv = 0;
  #sendsSinceRecv = 0;

  constructor(inner: UdpTransport) {
    this.#inner = inner;
  }

  async send(data: Uint8Array): Promise<void> {
    this.sent.push(data);
    this.#sendsSinceRecv++;
    if (this.#sendsSinceRecv > this.maxSendsBeforeRecv) this.maxSendsBeforeRecv = this.#sendsSinceRecv;
    const key = hex(data);
    if (this.dropFirstSendOf.has(key)) {
      this.dropFirstSendOf.delete(key);
      return;
    }
    await this.#inner.send(data);
  }

  async recv(timeoutMs: number): Promise<UdpDatagram | null> {
    this.#sendsSinceRecv = 0;
    return this.#inner.recv(timeoutMs);
  }

  async drain(): Promise<number> {
    return this.#inner.drain ? this.#inner.drain() : 0;
  }

  async close(): Promise<void> {
    await this.#inner.close();
  }

  countOf(data: Uint8Array): number {
    const key = hex(data);
    return this.sent.filter((d) => hex(d) === key).length;
  }
}

async function liveHarness(loaderWindow: number, responseTimeoutMs = 400) {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK });
  const inner = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  const transport = new RecordingTransport(inner);
  const exchange = new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, maxResendRetries: 2, responseTimeoutMs, requestTimeoutMs: 20_000, loaderWindow, nonceSeed: 0x4242 });
  return {
    mock,
    transport,
    exchange,
    async close() {
      await exchange.close();
      await mock.close();
    },
  };
}

/** The plan `exchange()` will build for `request`: the nonce seed is fixed, and `#nextNonce` increments once before the first request. */
function planFor(request: Uint8Array): PlanStep[] {
  return planRequestSteps(P, MAIN, SDK, request, { nonce: 0x4243 });
}

test("W=1 sends exactly the planner's datagrams, one at a time, in order", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await liveHarness(1);
  try {
    const request = bigRequest();
    const expected = planFor(request).map((step) => step.datagram);
    const response = await h.exchange.exchange(request);
    assert.ok(response);
    assert.deepEqual(
      h.transport.sent.map(hex),
      expected.map(hex),
      "W=1 must put exactly the plan's datagrams on the wire, in the plan's order",
    );
    assert.equal(h.transport.maxSendsBeforeRecv, 1, "W=1 is stop-and-wait: never two sends without a receive between them");
    assert.equal(h.exchange.stats.loaderWindowsRun, 0, "W=1 must not enter the window sender at all");
    assert.equal(h.exchange.stats.loaderResends, 0);
    assert.equal(h.mock.stats.errors, 0);
  } finally {
    await h.close();
  }
});

test("W=4 puts the same datagrams on the wire as W=1, and the same response comes back", { timeout: TEST_TIMEOUT_MS }, async () => {
  const request = bigRequest();
  const w1 = await liveHarness(1);
  let w1Sent: string[];
  let w1Response: Uint8Array;
  try {
    const response = await w1.exchange.exchange(request);
    assert.ok(response);
    w1Response = response!;
    w1Sent = w1.transport.sent.map(hex);
  } finally {
    await w1.close();
  }

  const w4 = await liveHarness(4);
  try {
    const response = await w4.exchange.exchange(request);
    assert.ok(response);
    assert.deepEqual(hex(response!), hex(w1Response), "pipelining must not change the response");
    assert.deepEqual(w4.transport.sent.map(hex).sort(), w1Sent.slice().sort(), "pipelining must not change which datagrams are sent, only when");
    assert.ok(w4.transport.maxSendsBeforeRecv >= 2, "W=4 must send more than one loader chunk before blocking");
    assert.equal(w4.exchange.stats.loaderWindowsRun, 1);
    assert.equal(w4.exchange.stats.loaderResends, 0, "a lossless run needs no resends");
    assert.equal(w4.mock.stats.errors, 0);
  } finally {
    await w4.close();
  }
});

test("a chunk lost inside a W=4 window is the only one resent, and every record still runs once", { timeout: TEST_TIMEOUT_MS }, async () => {
  const h = await liveHarness(4, 300);
  try {
    const request = bigRequest();
    const steps = planFor(request);
    const loaders = steps.filter((s) => s.kind === "loader" && s.loaderWindowGroup !== undefined);
    assert.ok(loaders.length >= 5, `expected a multi-chunk loader run, got ${loaders.length}`);
    const victim = loaders[2]!.datagram;
    h.transport.dropFirstSendOf.add(hex(victim));

    const response = await h.exchange.exchange(request);
    assert.ok(response);
    for (let i = 0; i < 60; i++) assert.equal(readU64LE(response!, 4096 + i * 8), BigInt(0x77000000 + i));

    assert.equal(h.transport.countOf(victim), 2, "the lost chunk is sent twice");
    for (const loader of loaders) {
      if (hex(loader.datagram) === hex(victim)) continue;
      assert.equal(h.transport.countOf(loader.datagram), 1, `${loader.label} was resent although its ack arrived`);
    }
    assert.equal(h.exchange.stats.loaderResends, 1, "only the missing chunk is resent");
    assert.equal(h.mock.stats.loadersProcessed, loaders.length, "the dropped send never reached the console; each chunk lands exactly once");
    assert.equal(h.mock.stats.requestsExecuted, 1);
    assert.equal(h.mock.stats.activatesRun, 1);
    assert.equal(h.mock.stats.errors, 0);
    assert.equal(h.mock.stats.unknownFns, 0);
  } finally {
    await h.close();
  }
});

test("loaderWindow below 1 is refused when the exchange is built, before anything is sent", async () => {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK });
  const transport = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  try {
    for (const bad of [0, -1, 1.5, Number.NaN]) {
      assert.throws(() => new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, loaderWindow: bad }), /loaderWindow must be an integer >= 1/);
    }
    assert.equal(new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port }).loaderWindow, 4, "the default window is 4");
  } finally {
    await transport.close();
    await mock.close();
  }
});

// ---------------------------------------------------------------------------
// 3: the window sender on its own, against a hostile transport.
// ---------------------------------------------------------------------------

/** Deterministic PRNG, so a failing trial can be replayed from its seed. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface HostileOptions {
  /** Chance a sent chunk never reaches the console. Bounded by `maxDropsPerChunk`. */
  readonly dropSend: number;
  /** Chance an ack that did reach us is thrown away before the sender sees it. */
  readonly dropAck: number;
  /** Chance the console's ack is delivered twice. */
  readonly dupAck: number;
  /** How many sends of one chunk may be dropped, so a trial stays inside the retry budget. */
  readonly maxDropsPerChunk: number;
  /** How many acks for one chunk may be lost. With `maxDropsPerChunk` this bounds a chunk's failures to its resend budget. */
  readonly maxAckDropsPerTag: number;
  /** Whether the transport offers `drain()`; without it the sender falls back to a bounded zero-timeout loop. */
  readonly hasDrain: boolean;
}

/**
 * A transport that behaves as badly as the wire is allowed to: it drops
 * chunks, loses acks, duplicates acks, and always hands the sender the acks it
 * does have in a random order. It starts in the worst case — junk already
 * queued before the first send.
 */
class HostileTransport implements UdpTransport {
  readonly delivered = new Map<string, number>();
  readonly sendCounts = new Map<string, number>();
  readonly ackSeen = new Set<bigint>();
  /** Chunk keys sent again after the sender had already been handed their ack. */
  readonly sentAfterAck: string[] = [];
  maxConsecutiveSends = 0;
  #consecutiveSends = 0;
  readonly #tagOf = new Map<string, bigint>();
  readonly #drops = new Map<string, number>();
  readonly #ackDrops = new Map<bigint, number>();
  readonly #queue: UdpDatagram[] = [];
  readonly #random: () => number;
  readonly #options: HostileOptions;
  readonly drain?: () => Promise<number>;

  constructor(chunks: readonly LoaderWindowChunk[], random: () => number, options: HostileOptions) {
    this.#random = random;
    this.#options = options;
    for (const chunk of chunks) this.#tagOf.set(hex(chunk.datagram), chunk.ackTag);
    // Worst case from the first instruction: a stale ack for a tag nobody is
    // waiting for, a reply from the wrong port, and a wrong-length datagram.
    this.#queue.push({ data: ackDatagram(0xdeadbeefcafef00dn), address: "127.0.0.1", port: CONSOLE_PORT });
    this.#queue.push({ data: ackDatagram(chunks[0]!.ackTag), address: "127.0.0.1", port: CONSOLE_PORT + 1 });
    this.#queue.push({ data: new Uint8Array(37), address: "127.0.0.1", port: CONSOLE_PORT });
    if (options.hasDrain) {
      this.drain = async () => {
        const dropped = this.#queue.length;
        this.#queue.length = 0;
        return dropped;
      };
    }
  }

  async send(data: Uint8Array): Promise<void> {
    const key = hex(data);
    this.#consecutiveSends++;
    if (this.#consecutiveSends > this.maxConsecutiveSends) this.maxConsecutiveSends = this.#consecutiveSends;
    this.sendCounts.set(key, (this.sendCounts.get(key) ?? 0) + 1);
    const tag = this.#tagOf.get(key);
    assert.ok(tag !== undefined, "the window must only ever send the chunks it was given");
    if (this.ackSeen.has(tag)) this.sentAfterAck.push(key);
    const dropped = this.#drops.get(key) ?? 0;
    if (dropped < this.#options.maxDropsPerChunk && this.#random() < this.#options.dropSend) {
      this.#drops.set(key, dropped + 1);
      return;
    }
    this.delivered.set(key, (this.delivered.get(key) ?? 0) + 1);
    this.#queue.push({ data: ackDatagram(tag), address: "127.0.0.1", port: CONSOLE_PORT });
    if (this.#random() < this.#options.dupAck) this.#queue.push({ data: ackDatagram(tag), address: "127.0.0.1", port: CONSOLE_PORT });
  }

  async recv(_timeoutMs: number): Promise<UdpDatagram | null> {
    this.#consecutiveSends = 0;
    while (this.#queue.length > 0) {
      // Always out of order: the sender may not assume acks come back in the
      // order its chunks went out.
      const [datagram] = this.#queue.splice(Math.floor(this.#random() * this.#queue.length), 1);
      const isAck = datagram!.port === CONSOLE_PORT && datagram!.data.length === 8;
      const tag = isAck ? readU64LE(datagram!.data, 0) : null;
      if (tag !== null && this.#tagIsOurs(tag)) {
        const lost = this.#ackDrops.get(tag) ?? 0;
        if (lost < this.#options.maxAckDropsPerTag && this.#random() < this.#options.dropAck) {
          this.#ackDrops.set(tag, lost + 1);
          continue;
        }
      }
      if (tag !== null) this.ackSeen.add(tag);
      return datagram!;
    }
    return null; // nothing queued: from the sender's side, a wait that expired
  }

  #tagIsOurs(tag: bigint): boolean {
    for (const value of this.#tagOf.values()) if (value === tag) return true;
    return false;
  }

  async close(): Promise<void> {}
}

function runTrial(seed: number, window: number, chunks: readonly LoaderWindowChunk[], options: HostileOptions) {
  const random = mulberry32(seed);
  const transport = new HostileTransport(chunks, random, options);
  return {
    transport,
    result: runLoaderWindow(chunks, {
      transport,
      consolePort: CONSOLE_PORT,
      window,
      responseTimeoutMs: 50,
      deadline: Date.now() + 30_000,
    }),
  };
}

test("W in {2,4,8} under loss, reorder, duplicate acks and ack loss: no gaps, no double executions", { timeout: 60_000 }, async () => {
  const steps = planFor(bigRequest()).filter((s) => s.kind === "loader" && s.loaderWindowGroup !== undefined);
  assert.ok(steps.length >= 8, `need at least 8 real loader chunks to fuzz, got ${steps.length}`);
  const allChunks = steps.map(chunkOf);

  let trials = 0;
  let failures = 0;
  let resends = 0;
  const problems: string[] = [];
  for (const window of [2, 4, 8]) {
    for (let seed = 1; seed <= 400; seed++) {
      const count = 2 + (seed % (allChunks.length - 1));
      const chunks = allChunks.slice(0, count);
      const options: HostileOptions = {
        dropSend: 0.1 + (seed % 5) * 0.08,
        dropAck: (seed % 4) * 0.1,
        dupAck: (seed % 3) * 0.15,
        maxDropsPerChunk: 1,
        maxAckDropsPerTag: 1,
        hasDrain: seed % 2 === 0,
      };
      const trial = runTrial(seed * 31 + window, window, chunks, options);
      trials++;
      try {
        const result = await trial.result;
        resends += result.resends;
      } catch (error) {
        failures++;
        problems.push(`window=${window} seed=${seed}: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      const t = trial.transport;
      for (const chunk of chunks) {
        const key = hex(chunk.datagram);
        if ((t.delivered.get(key) ?? 0) < 1) problems.push(`window=${window} seed=${seed}: GAP — ${chunk.label} never reached the console`);
        const sends = t.sendCounts.get(key) ?? 0;
        if (sends > 1 + chunk.maxResends) problems.push(`window=${window} seed=${seed}: ${chunk.label} sent ${sends} times, budget is ${1 + chunk.maxResends}`);
      }
      if (t.sentAfterAck.length > 0) problems.push(`window=${window} seed=${seed}: DOUBLE EXECUTION — ${t.sentAfterAck.length} chunk send(s) after their ack had arrived`);
      if (t.maxConsecutiveSends > window) problems.push(`window=${window} seed=${seed}: ${t.maxConsecutiveSends} sends in flight, window is ${window}`);
    }
  }

  assert.equal(problems.length, 0, problems.slice(0, 5).join("\n"));
  assert.equal(failures, 0, `every trial loses at most one send per chunk, inside the 2-resend budget, so none may fail:\n${problems.slice(0, 3).join("\n")}`);
  assert.ok(resends > 0, `the fuzz must actually lose chunks; ${trials} trials produced no resend at all`);
});

test("a chunk that never gets through fails with a transient error naming it, not silently", async () => {
  const steps = planFor(bigRequest()).filter((s) => s.kind === "loader" && s.loaderWindowGroup !== undefined);
  const chunks = steps.slice(0, 4).map(chunkOf);
  const options: HostileOptions = { dropSend: 1, dropAck: 0, dupAck: 0, maxDropsPerChunk: 99, maxAckDropsPerTag: 0, hasDrain: true };
  const trial = runTrial(7, 4, chunks, options);
  await assert.rejects(trial.result, (error: unknown) => {
    assert.ok(error instanceof TransientError);
    assert.match(error.message, /ack timed out after 2 resend\(s\) in a W=4 loader window/);
    return true;
  });
  for (const chunk of chunks) {
    assert.equal(trial.transport.sendCounts.get(hex(chunk.datagram)), 1 + chunk.maxResends, "each chunk gets its whole budget and no more");
  }
});

test("two chunks sharing an ack tag are refused rather than acked ambiguously", async () => {
  const steps = planFor(bigRequest()).filter((s) => s.kind === "loader" && s.loaderWindowGroup !== undefined);
  const chunks = steps.slice(0, 3).map(chunkOf);
  const clashing: LoaderWindowChunk[] = [chunks[0]!, chunks[1]!, { ...chunks[2]!, ackTag: chunks[0]!.ackTag }];
  const transport = new HostileTransport(clashing, mulberry32(1), { dropSend: 0, dropAck: 0, dupAck: 0, maxDropsPerChunk: 0, maxAckDropsPerTag: 0, hasDrain: true });
  await assert.rejects(
    runLoaderWindow(clashing, { transport, consolePort: CONSOLE_PORT, window: 4, responseTimeoutMs: 50, deadline: Date.now() + 1000 }),
    /duplicate loader ack tag/,
  );
  assert.equal(transport.sendCounts.size, 0, "nothing may go on the wire once the tags are known to clash");
});
