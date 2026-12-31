/**
 * One byte stream to one board: framing in both directions, request/reply, CREDIT flow control,
 * and the ALIVE watchdog. Ported from `esp32.py`'s `Radio`, minus everything the barebones path
 * does not need.
 *
 * **CREDIT flow control** paces the write side the way pokeldn's `_write_loop` does. The board
 * credits bytes it has consumed (`MSG_CREDIT`, a cumulative count reset to 0 by each HELLO); the
 * host keeps under `FLOW_WINDOW` bytes in flight so a command waiting on a full Wi-Fi queue stalls
 * the host instead of overflowing the board's 16 KB RX ring. This matters precisely because the
 * things that hand the board bursts — the 44-record identity burst (~21 KB back to back) and the
 * ladder's fragment uploads — are exactly what a 16 KB ring drops without it. The window only
 * engages once the first CREDIT arrives; a board that never credits (older firmware) is written
 * unthrottled, as before. A burst the board never counts (bytes lost on the line) would hold the
 * window shut forever, so a stall of `FLOW_STALL_MS` while crediting, or `FLOW_BLIND_MS` of silence,
 * writes the uncounted bytes off and reopens it (a resync).
 *
 * What is still deliberately missing:
 *  - **BAUD negotiation.** We open at the firmware's own 115200 and stay there. The S3/C3/C6 run
 *    over USB Serial/JTAG where the line rate means nothing anyway. A classic UART board at 115200
 *    is ~11.5 KB/s against a ~91 KB first second of a seat, and keeps the last run's BAUD until it
 *    resets — so one is still unproven here (reported, not fixed).
 *  - **Rate search and the board's reset-on-open dance.** One HELLO, one answer.
 */

import { trace } from '../log.ts';
import {
  ALIVE_EVERY_MS,
  ALIVE_FIRMWARE,
  CMD_ALIVE,
  CMD_HELLO,
  FrameReader,
  MSG_CREDIT,
  MSG_INFO,
  MSG_LOG,
  MSG_RESULT,
  PROTOCOL_VERSION,
  boardTarget,
  encodeFrame,
  firmwareVersion,
  parseInfo,
  parseResult,
  versionAtLeast,
  type BoardInfo,
  type Frame,
} from './esp32-protocol.ts';

/**
 * The byte stream to the board. One method per thing a serial port does, so the driver can be
 * driven by a real tty, a fake in a test, or anything else that carries bytes (BLE, a socket).
 */
export interface SerialPort {
  write(data: Uint8Array): Promise<void>;
  /** Registers a reader. Returns a function that removes it. */
  onData(listener: (data: Uint8Array) => void): () => void;
  /** Called when the stream ends, with the error that ended it if there was one. */
  onClose(listener: (error?: Error) => void): () => void;
  close(): Promise<void>;
}

export class RadioError extends Error {}

/** Half the board's 16 KB RX ring (`esp32.py` FLOW_WINDOW): the most the host keeps in flight. */
const FLOW_WINDOW = 8192;
/** A board still crediting but gone quiet mid-burst this long has lost the uncounted bytes (0.3 s). */
const FLOW_STALL_MS = 300;
/** A board silent this long — longer than any reader holds the line — has too (5 s). */
const FLOW_BLIND_MS = 5000;

export type MessageListener = (frame: Frame) => void;

interface Pending {
  replyType: number;
  command: number;
  resolve: (payload: Uint8Array) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class Esp32Link {
  private boardInfo: BoardInfo | undefined;
  private readonly port: SerialPort;
  private readonly reader = new FrameReader();
  private readonly listeners = new Set<MessageListener>();
  private readonly closeListeners = new Set<(error?: Error) => void>();
  private pending: Pending | undefined;
  /** Serialises `request`, the way `esp32.py` serialises it with `_request_lock`. */
  private queue: Promise<unknown> = Promise.resolve();
  private alive: ReturnType<typeof setInterval> | undefined;
  private closed = false;
  private lost: Error | undefined;

  // --- CREDIT flow control (see this file's header). All counts are bytes since the last HELLO. ---
  /** Serialises every write, so counts stay consistent and frames never interleave on the wire. */
  private writeChain: Promise<void> = Promise.resolve();
  /** Bytes handed to the serial port. */
  private flowWritten = 0;
  /** Bytes the board has acknowledged consuming (plus any written off by a resync). */
  private flowCredited = 0;
  /** Bytes written off by a resync; folds a late straggler credit back in. */
  private flowLost = 0;
  /** Off until the first CREDIT arrives; a board that never credits is never throttled. */
  private flow = false;
  /** When the last CREDIT arrived, so a resync can tell a quiet-but-alive board from a dead one. */
  private creditSeen = 0;
  /** Wakers for writes parked on a full window; a CREDIT or a close releases them. */
  private readonly creditWaiters = new Set<() => void>();
  /** How many times the window was reopened by writing off uncounted bytes. Diagnostics only. */
  flowResyncs = 0;

  private constructor(port: SerialPort) {
    this.port = port;
    port.onData((data) => this.onData(data));
    port.onClose((error) => this.onClosed(error));
  }

  /** The board's HELLO reply. Reading it before `open` has finished is a programming error. */
  get info(): BoardInfo {
    if (!this.boardInfo) throw new RadioError('the board has not said hello yet');
    return this.boardInfo;
  }

  /**
   * Says hello, checks the protocol version, and starts the watchdog if the firmware watches.
   * The reader is attached in the constructor, before the HELLO goes out, so its reply cannot
   * be missed.
   *
   * The HELLO is retried, and that is not belt-and-braces: a board prints its ROM banner with no
   * delimiter in front of it, and the first delimiter to arrive afterwards is the end of the INFO
   * frame — so the banner and the first INFO fuse into one frame that fails its checksum and the
   * first HELLO always goes unanswered. `esp32.py` retries five times (`_find_rate`) for the same
   * reason. The fake board's banner put this back after it was left out.
   */
  static async open(port: SerialPort, options: { helloTimeoutMs?: number; helloAttempts?: number } = {}): Promise<Esp32Link> {
    const link = new Esp32Link(port);
    const attempts = options.helloAttempts ?? 5;
    try {
      let payload: Uint8Array | undefined;
      let lastError: unknown;
      for (let attempt = 0; attempt < attempts && payload === undefined; attempt++) {
        try {
          payload = await link.request(CMD_HELLO, new Uint8Array(0), MSG_INFO, options.helloTimeoutMs ?? 500);
        } catch (error) {
          lastError = error;
          trace({ rec: 'esp32-hello-retry', attempt: attempt + 1, of: attempts, error: String(error) });
        }
      }
      if (payload === undefined) throw lastError instanceof Error ? lastError : new RadioError('the board did not answer HELLO');
      const info = parseInfo(payload);
      if (info.version !== PROTOCOL_VERSION) {
        throw new RadioError(`board speaks protocol ${info.version}, host speaks ${PROTOCOL_VERSION}`);
      }
      link.boardInfo = info;
      trace({ rec: 'esp32-hello', target: boardTarget(info), firmware: firmwareVersion(info).join('.'), text: info.text });
      if (versionAtLeast(firmwareVersion(info), ALIVE_FIRMWARE)) link.startAlive();
      else trace({ rec: 'esp32-no-watchdog', firmware: firmwareVersion(info).join('.') });
      return link;
    } catch (error) {
      await link.close().catch(() => {});
      throw error;
    }
  }

  /** Every message the board sends, until the returned function is called. */
  subscribe(listener: MessageListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Called once when the board's stream ends, with the error that ended it if there was one. */
  onClose(listener: (error?: Error) => void): () => void {
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  /** Queues one command: waits on the flow window if the board has one, but not for a reply. */
  async send(type: number, payload: Uint8Array = new Uint8Array(0)): Promise<void> {
    if (this.closed) throw new RadioError(this.lost ? `the board left USB: ${this.lost.message}` : 'the link is closed');
    let frame = encodeFrame(type, payload);
    if (type === CMD_HELLO) {
      // A leading delimiter ends whatever partial frame a previous client left in the board's
      // decoder; the firmware skips the empty frame that makes (`esp32.py` send, `wire.c` reader).
      const withLead = new Uint8Array(frame.length + 1);
      withLead.set(frame, 1);
      frame = withLead;
    }
    await this.writeFramed(type, frame);
  }

  /** Serialises writes through `writeChain`, so a parked write cannot be overtaken on the wire. */
  private writeFramed(type: number, frame: Uint8Array): Promise<void> {
    const run = this.writeChain.then(
      () => this.doWrite(type, frame),
      () => this.doWrite(type, frame),
    );
    this.writeChain = run.catch(() => {});
    return run;
  }

  private async doWrite(type: number, frame: Uint8Array): Promise<void> {
    if (this.flow) await this.awaitWindow(type, frame.length);
    if (this.closed) throw new RadioError(this.lost ? `the board left USB: ${this.lost.message}` : 'the link is closed');
    await this.port.write(frame);
    this.flowWritten += frame.length;
    if (type === CMD_HELLO) {
      // The board restarts its byte count after a HELLO's delimiter (`wire_credit_reset`) and
      // answers CREDIT 0, so the window reopens from empty across it.
      this.flowWritten = 0;
      this.flowCredited = 0;
      this.flowLost = 0;
    }
  }

  /** Blocks while the window is full, writing off bytes the board never counted if it stalls. */
  private async awaitWindow(type: number, frameLen: number): Promise<void> {
    let last = this.flowCredited;
    let since = Date.now();
    while (!this.closed) {
      const inFlight = this.flowWritten - this.flowCredited;
      // A HELLO resets the board's count, so it waits until nothing at all is in flight.
      const full = type === CMD_HELLO ? inFlight > 0 : inFlight + frameLen > FLOW_WINDOW;
      if (!full) return;
      if (this.flowCredited !== last) {
        last = this.flowCredited;
        since = Date.now();
      } else {
        const quiet = Date.now() - since;
        if ((quiet > FLOW_STALL_MS && this.creditSeen > since + (FLOW_STALL_MS * 2) / 3) || quiet > FLOW_BLIND_MS) {
          this.flowResyncs += 1;
          const writtenOff = this.flowWritten - this.flowCredited;
          this.flowLost += writtenOff;
          this.flowCredited = this.flowWritten;
          trace({ rec: 'esp32-flow-resync', writtenOff, resyncs: this.flowResyncs });
          return;
        }
      }
      await this.waitForCredit(50);
    }
  }

  /** Resolves after `ms`, or as soon as a CREDIT (or a close) wakes it. */
  private waitForCredit(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.creditWaiters.delete(wake);
        resolve();
      }, ms);
      const wake = (): void => {
        clearTimeout(timer);
        resolve();
      };
      this.creditWaiters.add(wake);
    });
  }

  private notifyCredit(): void {
    for (const wake of [...this.creditWaiters]) {
      this.creditWaiters.delete(wake);
      wake();
    }
  }

  private onCredit(payload: Uint8Array): void {
    if (payload.length !== 4) return;
    const credit = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0, true);
    this.creditSeen = Date.now();
    // A count above what we have written is a straggler from before the last HELLO reset; the board
    // cannot have consumed bytes we never sent. A count that fits folds any written-off bytes back
    // in, so a resync that guessed high is corrected.
    if (credit <= this.flowWritten) {
      this.flowLost = Math.min(this.flowLost, this.flowWritten - credit);
      this.flowCredited = Math.max(this.flowCredited, credit + this.flowLost);
      this.flow = true;
      this.notifyCredit();
    }
  }

  /**
   * Sends a command and waits for the next message of `replyType`. A MSG_RESULT reply is checked:
   * it must name this command, and carry code 0, or this throws — the same contract as
   * `esp32.py`'s `request`, and the reason a RESULT for some other command is skipped rather than
   * mistaken for ours.
   */
  request(type: number, payload: Uint8Array, replyType: number, timeoutMs = 3000): Promise<Uint8Array> {
    const run = this.queue.then(
      () => this.requestNow(type, payload, replyType, timeoutMs),
      () => this.requestNow(type, payload, replyType, timeoutMs),
    );
    this.queue = run.catch(() => {});
    return run;
  }

  private async requestNow(type: number, payload: Uint8Array, replyType: number, timeoutMs: number): Promise<Uint8Array> {
    if (this.lost) throw new RadioError(`the board left USB: ${this.lost.message}`);
    const result = new Promise<Uint8Array>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending = undefined;
        reject(new RadioError(`no reply 0x${replyType.toString(16)} to command 0x${type.toString(16)}`));
      }, timeoutMs);
      this.pending = { replyType, command: type, resolve, reject, timer };
    });
    try {
      await this.send(type, payload);
    } catch (error) {
      this.settle(undefined, error instanceof Error ? error : new Error(String(error)));
      throw error;
    }
    return result;
  }

  private settle(payload: Uint8Array | undefined, error?: Error): void {
    const pending = this.pending;
    if (!pending) return;
    this.pending = undefined;
    clearTimeout(pending.timer);
    if (error) pending.reject(error);
    else pending.resolve(payload!);
  }

  private startAlive(): void {
    this.alive = setInterval(() => {
      // Nothing waits on ALIVE: it only keeps the board's watchdog fed. A write that fails here
      // means the link is already gone, and `onClosed` reports that.
      this.send(CMD_ALIVE).catch(() => {});
    }, ALIVE_EVERY_MS);
    this.alive.unref?.();
  }

  private onData(data: Uint8Array): void {
    for (const frame of this.reader.feed(data)) this.dispatch(frame);
  }

  private dispatch(frame: Frame): void {
    if (frame.type === MSG_LOG) {
      // Errors go to the capture file, not just stdout.
      trace({ rec: 'esp32-log', text: new TextDecoder().decode(frame.payload) });
    }
    if (frame.type === MSG_CREDIT) {
      this.onCredit(frame.payload); // paces the write side; see this file's header
      return;
    }
    const pending = this.pending;
    if (pending && frame.type === pending.replyType) {
      if (frame.type === MSG_RESULT) {
        const result = parseResult(frame.payload);
        // Not ours: a RESULT for another command. Leave the wait standing.
        if (result.command !== pending.command) return;
        if (result.code !== 0) {
          this.settle(undefined, new RadioError(`command 0x${pending.command.toString(16)} failed: ${asHex(result.code)}`));
          return;
        }
      }
      this.settle(frame.payload);
      return;
    }
    for (const listener of [...this.listeners]) listener(frame);
  }

  private onClosed(error?: Error): void {
    if (this.closed) return;
    this.closed = true;
    this.lost = error;
    if (this.alive) clearInterval(this.alive);
    this.notifyCredit(); // a write parked on the window must not hang past the board leaving
    trace({ rec: 'esp32-link-closed', ...(error ? { error: error.message } : {}) });
    this.settle(undefined, new RadioError(error ? `the board left USB: ${error.message}` : 'the board link closed'));
    for (const listener of [...this.closeListeners]) listener(error);
  }

  async close(): Promise<void> {
    if (this.alive) clearInterval(this.alive);
    this.closed = true;
    this.notifyCredit(); // release any write parked on the window
    this.settle(undefined, new RadioError('the link was closed'));
    this.listeners.clear();
    this.closeListeners.clear();
    await this.port.close().catch(() => {});
  }
}

function asHex(code: number): string {
  return code < 0 ? `-0x${(-code).toString(16)}` : `0x${code.toString(16)}`;
}
