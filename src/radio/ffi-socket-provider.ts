/**
 * `SocketProvider`, implemented with direct libc calls through `node:ffi` — no separate
 * privileged process. `socket`/`bind`/`setsockopt`/`send`/`close` are fast calls, made
 * straight from this (main) thread; `recv` blocks, so it runs in a dedicated worker per
 * handle (`recv-worker.ts`, which explains why and the TOCTOU hazard its design avoids).
 *
 * Privilege: `AF_NETLINK` needs nothing extra; `AF_PACKET` needs `CAP_NET_RAW`, and nl80211's
 * admin commands (`NEW_INTERFACE`, `CONNECT`, ...) need `CAP_NET_ADMIN` *at send time*
 * (`netlink_capable()` checks the sender's current credentials, not just the socket
 * opener's — "open as root, then drop" does not work here). Run this process with those two
 * ambient capabilities rather than as root; see the package README for the exact command.
 */

import { Worker } from 'node:worker_threads';
import { dlopen } from 'node:ffi';
import { trace } from '../log.ts';
import type { SocketProvider } from './socket-provider.ts';

const SOL_SOCKET = 1;
const SO_RCVTIMEO = 20;
const RECV_TIMEOUT_MS = 250;

interface HandleState {
  fd: number;
  worker: Worker | undefined;
  dataListeners: Set<(payload: Uint8Array) => void>;
  closedListeners: Set<() => void>;
}

export class FfiSocketProvider implements SocketProvider {
  private readonly libc: {
    socket(domain: number, type: number, protocol: number): number;
    bind(fd: number, addr: Buffer, len: number): number;
    setsockopt(fd: number, level: number, name: number, value: Buffer, len: number): number;
    send(fd: number, payload: Buffer, len: bigint, flags: number): bigint;
    close(fd: number): number;
  };
  private readonly handles = new Map<number, HandleState>();
  private nextHandle = 1;

  constructor() {
    const lib = dlopen('libc.so.6', {
      socket: { arguments: ['int32', 'int32', 'int32'], return: 'int32' },
      bind: { arguments: ['int32', 'buffer', 'uint32'], return: 'int32' },
      setsockopt: { arguments: ['int32', 'int32', 'int32', 'buffer', 'uint32'], return: 'int32' },
      send: { arguments: ['int32', 'buffer', 'uint64', 'int32'], return: 'int64' },
      close: { arguments: ['int32'], return: 'int32' },
    });
    this.libc = lib.functions as typeof this.libc;
  }

  async open(domain: number, type: number, protocol: number): Promise<number> {
    const fd = this.libc.socket(domain, type, protocol);
    if (fd < 0) throw new Error(`socket(${domain}, ${type}, ${protocol}) failed`);

    const handle = this.nextHandle++;
    this.handles.set(handle, { fd, worker: undefined, dataListeners: new Set(), closedListeners: new Set() });
    trace({ rec: 'socket-open', handle, fd, domain, type, protocol });
    return handle;
  }

  async bind(handle: number, addr: Uint8Array): Promise<void> {
    const h = this.require(handle);
    const rc = this.libc.bind(h.fd, Buffer.from(addr), addr.length);
    trace({ rec: 'socket-bind', handle, fd: h.fd, ok: rc >= 0 });
    if (rc < 0) throw new Error(`bind failed (handle ${handle})`);
  }

  async setsockopt(handle: number, level: number, name: number, value: Uint8Array): Promise<void> {
    const h = this.require(handle);
    const rc = this.libc.setsockopt(h.fd, level, name, Buffer.from(value), value.length);
    if (rc < 0) throw new Error(`setsockopt(level=${level}, name=${name}) failed (handle ${handle})`);
  }

  async send(handle: number, payload: Uint8Array): Promise<number> {
    const h = this.require(handle);
    const n = Number(this.libc.send(h.fd, Buffer.from(payload), BigInt(payload.length), 0));
    if (n < 0) throw new Error(`send failed (handle ${handle})`);
    return n;
  }

  async closeHandle(handle: number): Promise<void> {
    const h = this.handles.get(handle);
    if (!h) return;
    this.handles.delete(handle);
    trace({ rec: 'socket-close', handle, fd: h.fd });

    if (!h.worker) {
      this.libc.close(h.fd); // recv() was never requested: this thread still owns the fd
      return;
    }
    // The worker owns its fd from here on (see recv-worker.ts): wait for it to confirm it
    // has stopped touching it before this resolves, so nothing can reuse that fd number
    // while a `recv()` on it might still be in flight.
    const worker = h.worker;
    await new Promise<void>((resolve) => {
      // `once` would be wrong: on a busy socket the next message is a `data` frame, and
      // `once` removes the listener whether or not it was the one we wanted — so the real
      // `stopped` arrives with nobody listening and this never resolves. That hung every
      // scan on this machine, because the monitor vif always has beacons arriving while
      // netlink sockets are quiet enough that the next message really is `stopped`.
      const onMessage = (msg: { type: string }) => {
        if (msg.type !== 'stopped') return;
        worker.off('message', onMessage);
        clearTimeout(guard);
        resolve();
      };
      // The worker closes its own fd and reports back within one SO_RCVTIMEO period. If it
      // somehow does not, give up rather than hang: terminate() below reclaims the thread.
      const guard = setTimeout(() => {
        worker.off('message', onMessage);
        trace({ rec: 'socket-close-timeout', handle, fd: h.fd, waitedMs: RECV_TIMEOUT_MS * 4 });
        resolve();
      }, RECV_TIMEOUT_MS * 4);
      worker.on('message', onMessage);
      worker.postMessage({ type: 'stop' });
    });
    await worker.terminate();
  }

  /** Every datagram `handle` receives, in order. Returns an unsubscribe function. */
  onData(handle: number, listener: (payload: Uint8Array) => void): () => void {
    const h = this.require(handle);
    h.dataListeners.add(listener);
    this.ensureWorker(handle, h);
    return () => h.dataListeners.delete(listener);
  }

  /** Fires if the fd dies on its own (not through `closeHandle`) — see recv-worker.ts for
   * what "on its own" can reliably mean here, absent a readable errno. */
  onClosed(handle: number, listener: () => void): () => void {
    const h = this.require(handle);
    h.closedListeners.add(listener);
    return () => h.closedListeners.delete(listener);
  }

  async close(): Promise<void> {
    await Promise.all([...this.handles.keys()].map((handle) => this.closeHandle(handle)));
  }

  private ensureWorker(handle: number, h: HandleState): void {
    if (h.worker) return;

    const timeout = Buffer.alloc(16); // struct timeval { long tv_sec; long tv_usec; } on x86_64
    timeout.writeBigInt64LE(BigInt(Math.floor(RECV_TIMEOUT_MS / 1000)), 0);
    timeout.writeBigInt64LE(BigInt((RECV_TIMEOUT_MS % 1000) * 1000), 8);
    const rc = this.libc.setsockopt(h.fd, SOL_SOCKET, SO_RCVTIMEO, timeout, timeout.length);
    if (rc < 0) throw new Error(`setsockopt(SO_RCVTIMEO) failed (handle ${handle})`);

    const worker = new Worker(new URL('./recv-worker.ts', import.meta.url), {
      workerData: { fd: h.fd, timeoutMs: RECV_TIMEOUT_MS },
    });
    worker.on('message', (msg: { type: string; payload?: Uint8Array; diedOnItsOwn?: boolean }) => {
      if (msg.type === 'data' && msg.payload) {
        for (const listener of h.dataListeners) listener(msg.payload);
      } else if (msg.type === 'stopped' && msg.diedOnItsOwn) {
        trace({ rec: 'socket-died', handle, fd: h.fd });
        for (const listener of h.closedListeners) listener();
      }
    });
    h.worker = worker;
  }

  private require(handle: number): HandleState {
    const h = this.handles.get(handle);
    if (!h) throw new Error(`no such handle: ${handle}`);
    return h;
  }
}
