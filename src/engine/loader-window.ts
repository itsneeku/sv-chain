/**
 * Send a run of loader-B chunks with up to W in flight at once.
 *
 * The live-proven sender behind `DEFAULT_LOADER_WINDOW`. Stop-and-wait (W=1) costs
 * one round trip per 1 KiB chunk, which on the measured link is where almost
 * all of a big rung's wall clock goes: in the 2026-12-30 `ro-hold` capture the
 * 40 loader-heavy exchanges took 15.0 s of the rung's 20.4 s, moving ~60 KB
 * each at ~100 KB/s against a link measured near 527 KiB/s.
 *
 * What this is NOT: a change to the wire. Every datagram here is the planner's
 * own loader-B datagram, byte for byte, in the planner's own order; only the
 * *timing* of the sends differs. The console's WAIT chain sees the same
 * requests and answers with the same 8-byte acks. W=1 therefore reproduces the
 * old stream exactly — `ConsoleExchange` does not even enter this function at
 * W=1 — and that is the safety net the whole change rests on.
 *
 * Only contiguous *plain* loader-B steps of one request may be passed here
 * (`PlanStep.loaderWindowGroup`, tagged by `@sv-chain/serve`'s planner). A loader-B
 * is idempotent — it copies bytes into the arena and acks — so a resend costs
 * nothing but the bytes. Nothing else in a plan is idempotent: resume loaders
 * must be read back before the executor they belong to, and executors,
 * activates and pulls either run records exactly once or read state a previous
 * step wrote. Those stay strictly one-at-a-time.
 *
 * The loss model: acks may arrive out of order,
 * may be duplicated, and may be lost outright, and a chunk may never reach the
 * console at all. Tracking the outstanding tags as a set, rather than waiting
 * for them in order, handles the first three; the timeout path resends only
 * the chunks still missing, so a single dropped chunk does not re-send the
 * whole window. One stale-RX drain runs before the first send; none runs
 * between sends inside the window, because a drain there would throw away the
 * in-flight acks this function is waiting for.
 */
import { FRAG_ACK_BYTES, readU64LEBig, viewOf } from "../serve/index.ts";
import { TransientError } from "./errors.ts";
import type { UdpTransport } from "./udp.ts";

export interface LoaderWindowChunk {
  /** The planner's loader-B datagram, sent unchanged. */
  readonly datagram: Uint8Array;
  /** The 8-byte ack the console answers this chunk with. Must be unique within the window. */
  readonly ackTag: bigint;
  /** Chunk sequence number, for error text only. */
  readonly seq: number;
  /** The plan step's label, for error text only. */
  readonly label: string;
  /** How many times this chunk may be resent before the window gives up. */
  readonly maxResends: number;
}

export interface LoaderWindowOptions {
  readonly transport: UdpTransport;
  /** Replies from any other source port are strays and are ignored, never an error. */
  readonly consolePort: number;
  /** How many chunks may be in flight at once. Clamped to 1..chunks.length. */
  readonly window: number;
  /** How long to wait for progress before resending what is still missing. */
  readonly responseTimeoutMs: number;
  /** Absolute `Date.now()` cut-off for the whole request; every wait is clamped to it. */
  readonly deadline: number;
  /** Counts a datagram from the wrong port or of the wrong length. */
  readonly onIgnored?: (() => void) | undefined;
  /** Counts an 8-byte datagram whose tag is not outstanding (a stale or duplicate ack). */
  readonly onRejected?: (() => void) | undefined;
  /** Counts one chunk resend. */
  readonly onResend?: (() => void) | undefined;
}

export interface LoaderWindowResult {
  /** Datagrams put on the wire, first sends plus resends. */
  readonly sent: number;
  readonly resends: number;
  /** The window actually used, after clamping to the number of chunks. */
  readonly effectiveWindow: number;
  readonly drained: number;
}

/** Discards whatever the transport has already queued. Uses the transport's own `drain` when it has one. */
async function drainTransport(transport: UdpTransport): Promise<number> {
  if (transport.drain) return transport.drain();
  let dropped = 0;
  while (dropped < 1024) {
    const datagram = await transport.recv(0);
    if (datagram === null) break;
    dropped++;
  }
  return dropped;
}

interface Outstanding {
  readonly chunk: LoaderWindowChunk;
  resends: number;
}

/**
 * Send `chunks` with up to `window` outstanding, and return once every one has
 * been acked. Throws `TransientError` if some chunk is still unacked after its
 * own resend budget — the same failure, and the same recovery for the caller,
 * as a stop-and-wait loader timeout.
 */
export async function runLoaderWindow(chunks: readonly LoaderWindowChunk[], options: LoaderWindowOptions): Promise<LoaderWindowResult> {
  if (chunks.length === 0) return { sent: 0, resends: 0, effectiveWindow: 0, drained: 0 };

  const seen = new Set<bigint>();
  for (const chunk of chunks) {
    if (seen.has(chunk.ackTag)) {
      // Two chunks sharing a tag would make an ack ambiguous: the window would
      // retire the wrong one and leave a hole in the arena that nothing reports.
      throw new Error(`internal: duplicate loader ack tag 0x${chunk.ackTag.toString(16)} in one loader window (${chunk.label})`);
    }
    seen.add(chunk.ackTag);
  }

  const { transport, consolePort, responseTimeoutMs, deadline } = options;
  const window = Math.max(1, Math.min(options.window, chunks.length));
  const drained = await drainTransport(transport);

  const outstanding = new Map<bigint, Outstanding>();
  let nextIndex = 0;
  let sent = 0;
  let resends = 0;

  // Top the window up to `window` in flight. Deliberately no drain in here.
  const fill = async (): Promise<void> => {
    while (outstanding.size < window && nextIndex < chunks.length) {
      const chunk = chunks[nextIndex]!;
      nextIndex++;
      await transport.send(chunk.datagram);
      sent++;
      outstanding.set(chunk.ackTag, { chunk, resends: 0 });
    }
  };

  await fill();

  while (outstanding.size > 0) {
    let waitUntil = Math.min(Date.now() + responseTimeoutMs, deadline);
    let timedOut = false;
    while (outstanding.size > 0) {
      const budget = waitUntil - Date.now();
      if (budget <= 0) {
        timedOut = true;
        break;
      }
      const datagram = await transport.recv(budget);
      if (datagram === null) {
        timedOut = true;
        break;
      }
      if (datagram.port !== consolePort || datagram.data.length !== FRAG_ACK_BYTES) {
        options.onIgnored?.();
        continue;
      }
      const tag = readU64LEBig(viewOf(datagram.data), 0);
      const item = outstanding.get(tag);
      if (item === undefined) {
        // A duplicate of an ack we already retired, or an ack for something
        // outside this window. Either way it is not progress and not an error.
        options.onRejected?.();
        continue;
      }
      outstanding.delete(tag);
      await fill();
      // Progress refreshes the wait: a chunk that really is missing still runs
      // out its own `responseTimeoutMs` with nothing arriving, and is resent.
      waitUntil = Math.min(Date.now() + responseTimeoutMs, deadline);
    }
    if (outstanding.size === 0) break;
    if (!timedOut) continue;

    for (const item of outstanding.values()) {
      if (item.resends >= item.chunk.maxResends) {
        throw new TransientError(
          `${item.chunk.label}: ack timed out after ${item.resends} resend(s) in a W=${window} loader window ` +
            `(seq=${item.chunk.seq}, want ack 0x${item.chunk.ackTag.toString(16)}, each wait up to ${responseTimeoutMs}ms, ` +
            `${outstanding.size} chunk(s) still outstanding)`,
        );
      }
    }
    for (const item of [...outstanding.values()]) {
      item.resends++;
      resends++;
      options.onResend?.();
      await transport.send(item.chunk.datagram);
      sent++;
    }
  }

  return { sent, resends, effectiveWindow: window, drained };
}
