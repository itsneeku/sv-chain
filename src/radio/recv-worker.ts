/**
 * One worker thread per open fd: nothing else runs here, because `recv(2)` through
 * `node:ffi` is a direct, synchronous foreign call that blocks the whole JS thread it runs
 * on — libuv never sees these fds (`uv_guess_handle` only knows AF_INET/AF_INET6/AF_UNIX), so
 * there is no event-loop-friendly way to wait on them. This thread's only job: block in
 * `recv`, post every datagram back, and stop cleanly when asked.
 *
 * Closing an fd from a thread that might still be blocked in `recv()` on it is a real TOCTOU
 * hazard (a privileged Rust helper this project used before this file existed had to handle
 * the same one), and two standard fixes for it do not work here, confirmed on this machine,
 * not assumed:
 *   - `shutdown()` on an AF_NETLINK socket fails outright (not every socket family
 *     supports a half-close).
 *   - closing the fd from a *different* thread while this one is blocked in `recv()` on it
 *     does not unblock that call on this kernel; it can hang well past any reasonable wait.
 * So this worker owns closing its own fd, and only this worker ever closes it: `recv()` runs
 * with `SO_RCVTIMEO` (set by the opener before this worker starts), so the blocking call is
 * always bounded, and between timeouts this checks whether `close()` was requested. Only
 * once this loop has actually stopped touching the fd does it close it and report back —
 * `closeHandle()` on the other side awaits that report before resolving.
 *
 * Telling "no data within the timeout" from "the fd just died" would normally read `errno`,
 * but a separate `__errno_location()` FFI call reads back 0 regardless of the real value in
 * every case tried on this machine (likely because the actual call executes on a different
 * underlying thread than the one `errno` is read back on) — not timing-sensitive, reproduced
 * with the pointer fetched once and reused. Absent a reliable errno, this uses *elapsed time*
 * instead: a `recv()` that fails well before its own timeout elapsed is a real error, not a
 * timeout; several in a row (not just one, which could just be racing the opener's own
 * `bind()`/`setsockopt()`) means the fd is dead, and this reports it as such.
 */

import { parentPort, workerData } from 'node:worker_threads';
import { dlopen } from 'node:ffi';

interface WorkerInit {
  fd: number;
  timeoutMs: number;
}

const { fd, timeoutMs } = workerData as WorkerInit;

const lib = dlopen('libc.so.6', {
  recv: { arguments: ['int32', 'buffer', 'uint64', 'int32'], return: 'int64' },
  close: { arguments: ['int32'], return: 'int32' },
});
const libc = lib.functions;

const FAST_FAILURE_THRESHOLD_MS = timeoutMs * 0.2;
const FAST_FAILURES_BEFORE_GIVING_UP = 5;

let stopRequested = false;
parentPort!.on('message', (msg: { type: string }) => {
  if (msg.type === 'stop') stopRequested = true;
});

async function run(): Promise<void> {
  const buf = Buffer.alloc(1 << 16);
  let fastFailures = 0;
  let diedOnItsOwn = false;

  while (!stopRequested) {
    const start = Date.now();
    const n = Number(libc.recv(fd, buf, BigInt(buf.length), 0));
    const elapsed = Date.now() - start;

    if (n > 0) {
      fastFailures = 0;
      // `buf` is pooled and reused every iteration, so its bytes must be copied out (not
      // sliced: Buffer#slice shares the backing ArrayBuffer) before the backing buffer can
      // be transferred to the main thread without corrupting the next iteration's read.
      const payload = Uint8Array.from(buf.subarray(0, n));
      parentPort!.postMessage({ type: 'data', payload }, [payload.buffer]);
    } else if (elapsed < FAST_FAILURE_THRESHOLD_MS) {
      fastFailures++;
      if (fastFailures >= FAST_FAILURES_BEFORE_GIVING_UP) {
        diedOnItsOwn = true;
        break;
      }
    } else {
      fastFailures = 0; // a normal SO_RCVTIMEO timeout: perfectly healthy, nothing to report
    }

    // Yield to the event loop so a pending 'stop' message actually gets delivered: this
    // synchronous loop would otherwise never give Node a turn to run that handler.
    await new Promise((resolve) => setImmediate(resolve));
  }

  libc.close(fd);
  parentPort!.postMessage({ type: 'stopped', diedOnItsOwn });
}

run();
