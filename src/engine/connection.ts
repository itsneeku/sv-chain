/**
 * Connects the vendored, frozen ns2jb engine (`sv-chain/ns2jb/engine/**`)
 * to our own transport, in one process. Replaces the use of the engine's
 * loopback-TCP listener (`engine/lib/connection.cjs`'s `listen()`, built for
 * a real console dialing a real TCP port) with `InProcessSocket`, and the
 * use of its loopback-HTTP bridge (`engine/shared/rpc.cjs` /
 * `engine/lib/bridge.cjs`) stays available for callers (like `@sv-chain/ladder`)
 * that need to run the engine's own stage modules, which are frozen and only
 * know how to reach a `NativeClient` through that bridge.
 *
 * Nothing in `sv-chain/ns2jb/engine/**` is edited; this file only changes
 * how it is *driven*.
 */
import { createRequire } from "node:module";
import { buildGreeting } from "../serve/index.ts";
import { ConsoleExchange } from "./exchange.ts";
import { InProcessSocket } from "./socket.ts";
import { CleanError } from "./errors.ts";

const DEFAULT_ENGINE_DIR = new URL("../../ns2jb/engine/", import.meta.url).pathname;

export interface EngineAddresses {
  readonly scratch: number;
  readonly main: number;
  readonly sdk: number;
}

export interface ConnectEngineOptions {
  readonly addresses: EngineAddresses;
  readonly exchange: ConsoleExchange;
  /**
   * Where `sv-chain/ns2jb/engine` lives for this session — the real
   * vendored copy by default, or a run-folder copy (see `setupRunFolder` in
   * `@sv-chain/ladder`) when the caller also needs the frozen stage modules.
   */
  readonly engineDir?: string;
  /**
   * The engine's per-read deadline on its side of the connection (replaces
   * `listen()`'s hardcoded 10000ms-then-120000ms progression, built for a
   * real TCP link with real RTT): one explicit value, ours to set, since the
   * hop is in-process now. Default 120000 — generous, because the binding
   * ceiling for any single exchange is `ConsoleExchange`'s own
   * `requestTimeoutMs`, not this one; this is only the engine's belt.
   */
  readonly connectionDeadlineMs?: number;
}

export interface EngineHandle {
  /** The frozen engine's `NativeClient`, already wired to `exchange`. */
  readonly native: unknown;
  /** The validated `parseHello`-shaped addresses `native` was built with — what `@sv-chain/ladder`'s `setupRunFolder` writes into `connection.json` for the frozen stage modules (`shared/rpc.cjs`'s `a` export). */
  readonly addresses: Record<string, unknown>;
  /** Runs the frozen engine's `qualify()` against `native`. Throws `CleanError` if it fails — the console is unaffected by a failed qualify. */
  qualify(): Promise<Record<string, unknown>>;
  /** Starts the frozen engine's loopback HTTP bridge (`lib/bridge.cjs`) in this process, for stage modules that reach `native` only through `shared/rpc.cjs`. */
  startBridge(): Promise<EngineBridge>;
  close(): Promise<void>;
}

export interface EngineBridge {
  readonly port: number;
  close(): Promise<void>;
}

/**
 * A minimal incremental parser for the engine's own request-packet framing
 * (`engine/lib/native.cjs`'s `requestPacket`/`stopPacket`): a fixed 0x20
 * header gives `count`/`dataLen`, from which the exact total length follows.
 * `connection.write()` may split one packet across several `data` events (it
 * is a plain duplex, not datagram-framed), so bytes are buffered here.
 */
class RequestFramer {
  #buffer: Uint8Array<ArrayBufferLike> = new Uint8Array(0);

  push(chunk: Uint8Array<ArrayBufferLike>): Uint8Array<ArrayBufferLike>[] {
    this.#buffer = concat(this.#buffer, chunk);
    const packets: Uint8Array[] = [];
    for (;;) {
      if (this.#buffer.length < 0x20) break;
      const view = new DataView(this.#buffer.buffer, this.#buffer.byteOffset, this.#buffer.byteLength);
      const count = Number(view.getBigUint64(8, true));
      const dataLen = Number(view.getBigUint64(16, true));
      const total = count === 0 ? 0x20 : 0x20 + align8(dataLen) + count * 40;
      if (this.#buffer.length < total) break;
      packets.push(this.#buffer.slice(0, total));
      this.#buffer = this.#buffer.slice(total);
    }
    return packets;
  }
}

function align8(value: number): number {
  return (value + 7) & ~7;
}

function concat(a: Uint8Array<ArrayBufferLike>, b: Uint8Array<ArrayBufferLike>): Uint8Array<ArrayBufferLike> {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Wires the frozen engine to `options.exchange` and returns a handle to run
 * `qualify()` and, optionally, the engine's HTTP bridge against it.
 *
 * The greeting mechanism (`parseHello`) is reused as a pure validator, not as
 * an I/O step: since we choose every address ourselves, there is no console
 * dialing in to learn them from. `buildGreeting` + `parseHello` together give
 * the exact `addresses` shape `NativeClient` expects, with the engine's own
 * validation (Violet SDK CRC, GOT/memmove offsets, resume-context layout)
 * applied for free.
 */
export async function connectEngine(options: ConnectEngineOptions): Promise<EngineHandle> {
  const engineDir = options.engineDir ?? DEFAULT_ENGINE_DIR;
  const require_ = createRequire(engineDir.endsWith("/") ? engineDir : `${engineDir}/`);
  const { Connection, parseHello } = require_("./lib/connection.cjs") as {
    Connection: new (socket: unknown, timeout?: number) => {
      write(bytes: Uint8Array): Promise<void>;
      close(): void;
      fail(error: Error): void;
      readonly error: Error | null;
    };
    parseHello: (bytes: Uint8Array) => Record<string, unknown>;
  };
  const { NativeClient } = require_("./lib/native.cjs") as { NativeClient: new (connection: unknown, addresses: unknown) => unknown };
  const { qualify } = require_("./lib/qualify.cjs") as { qualify: (native: unknown) => Promise<Record<string, unknown>> };

  const addresses = parseHello(Buffer.from(buildGreeting(options.addresses)));

  const [engineEnd, ourEnd] = InProcessSocket.pair();
  const connection = new Connection(engineEnd, options.connectionDeadlineMs ?? 120_000);
  const native = new NativeClient(connection, addresses);

  const framer = new RequestFramer();
  let pumping = Promise.resolve();
  ourEnd.on("data", (chunk: Uint8Array) => {
    const packets = framer.push(chunk);
    for (const packet of packets) {
      pumping = pumping.then(async () => {
        try {
          const response = await options.exchange.exchange(packet);
          if (response !== null && !connection.error) ourEnd.write(response);
        } catch (error) {
          // The exchange gave up on this request (e.g. exhausted resends, or
          // an unsupported step kind): there is no response to send back, and
          // leaving the engine's own `connection.read()` to its 120s deadline
          // would turn a fast, diagnosable failure into a slow, silent one.
          // Fail the connection with the REAL error (not a generic "closed")
          // so whatever called into the engine sees why, not just that the
          // link died.
          connection.fail(error instanceof Error ? error : new Error(String(error)));
        }
      });
    }
  });

  return {
    native,
    addresses,
    async qualify() {
      try {
        return await qualify(native);
      } catch (error) {
        throw new CleanError(error instanceof Error ? error.message : String(error), { cause: error });
      }
    },
    async startBridge() {
      const { serve } = require_("./lib/bridge.cjs") as { serve: (native: unknown) => Promise<{ port: number; close(): Promise<void> }> };
      const bridge = await serve(native);
      return { port: bridge.port, close: () => bridge.close() };
    },
    async close() {
      await pumping.catch(() => {});
      connection.close();
      ourEnd.destroy();
      await options.exchange.close();
    },
  };
}
