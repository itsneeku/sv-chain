/**
 * An in-process stand-in for the TCP socket ns2jb's `engine/lib/connection.cjs`
 * expects, so the engine and our transport live in one process.
 *
 * Today the engine talks to a Python shim over loopback TCP, which exists only
 * because the radio lived in another process. `Connection` touches a socket in
 * exactly five ways — `setNoDelay`, the data/error/end/close events, `write`
 * and `destroy` — so a duplex satisfies it completely and the engine needs NO
 * edit. That matters: the engine is frozen.
 */
import { Duplex } from 'node:stream';

/** One end of an in-process pair. Looks enough like `net.Socket` for the engine. */
export class InProcessSocket extends Duplex {
  #peer: InProcessSocket | undefined;

  constructor() {
    super({ allowHalfOpen: false });
  }

  /** `net.Socket` has it; a duplex does not. The engine calls it once. */
  setNoDelay(_enable?: boolean): this {
    return this;
  }

  _read(): void {
    // Nothing to pull: the peer pushes.
  }

  _write(chunk: Buffer, _encoding: BufferEncoding, done: (error?: Error | null) => void): void {
    const peer = this.#peer;
    if (!peer) {
      done(new Error('socket is not connected'));
      return;
    }
    peer.push(chunk);
    done();
  }

  _destroy(error: Error | null, done: (error?: Error | null) => void): void {
    const peer = this.#peer;
    this.#peer = undefined;
    if (peer) {
      peer.#peer = undefined;
      peer.push(null);
      queueMicrotask(() => peer.destroy());
    }
    done(error);
  }

  /** Connects two fresh sockets back to back. */
  static pair(): [InProcessSocket, InProcessSocket] {
    const a = new InProcessSocket();
    const b = new InProcessSocket();
    a.#peer = b;
    b.#peer = a;
    return [a, b];
  }
}
