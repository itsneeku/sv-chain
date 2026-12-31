/**
 * The sub-seam below `netlink.ts`/`packet.ts`: six raw-socket operations, nothing else. This
 * interface is what made the privileged helper swappable — `radiod-client.ts` (a unix-socket
 * client to a separate Rust process) was the first implementation; `ffi-socket-provider.ts`
 * (direct libc calls through `node:ffi`, no separate process) is the current and only one. A
 * future Windows path (pokeldn's `ldnd` lends kernel sockets over a pipe for the same reason)
 * is a third implementation of this same interface, reusing every line of `netlink.ts`,
 * `genl.ts`, `nl80211.ts`, `rtnetlink.ts`, `packet.ts` and `radiotap.ts` unchanged.
 */

export interface SocketProvider {
  open(domain: number, type: number, protocol: number): Promise<number>;
  bind(handle: number, addr: Uint8Array): Promise<void>;
  setsockopt(handle: number, level: number, name: number, value: Uint8Array): Promise<void>;
  send(handle: number, payload: Uint8Array): Promise<number>;
  closeHandle(handle: number): Promise<void>;

  /** Every datagram `handle` receives, in order. Returns an unsubscribe function. */
  onData(handle: number, listener: (payload: Uint8Array) => void): () => void;
  /** Fires once, when the fd behind `handle` dies on its own (not via `closeHandle`). */
  onClosed(handle: number, listener: () => void): () => void;

  /** Tears down the whole provider: every open handle, and whatever thread or process backs it. */
  close(): Promise<void>;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
