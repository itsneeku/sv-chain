/**
 * The IP/UDP seam `ConsoleExchange` runs on. Kept as a narrow interface on
 * purpose, so nothing above it knows whether a
 * datagram travelled over a real `dgram.Socket` bound to the LDN interface,
 * the `@sv-chain/radio` frame path, or a recorded capture — `@sv-chain/radio` is a
 * later, possibly different, implementation of this same interface, not a
 * reason to couple to raw frames here.
 *
 * The contract is `send`/`recv`/`close`, with an optional `drain`.
 *
 * Measured, not assumed (live hardware, 2026-12-30, corrected same day): an
 * earlier pass concluded the host kernel could not deliver this traffic to an
 * ordinary socket. That was wrong — the real cause was this machine's `ufw`
 * firewall silently dropping 804 packets on the LDN interface, including the
 * console's unicast replies (`[UFW BLOCK] ... PROTO=UDP DPT=12345`). With
 * `ufw allow in on <ldn interface>` and a live seat, a plain UDP socket bound
 * to `0.0.0.0:12345` received 401 packets in 20 s — both the console's LDN
 * broadcast and its unicast replies arrive normally. So: **plain
 * `node:dgram`, not raw capture and not hand-built IP/UDP headers, is the
 * right (and only) implementation of this interface** — there is no
 * userspace IP/UDP layer to build. Two things a live driver must still get
 * right, not quirks: bind `0.0.0.0` (a socket bound to one unicast address
 * will not receive the console's broadcast traffic) with `SO_BINDTODEVICE`
 * pinning it to the LDN interface; and the firewall rule above is a
 * prerequisite, not an implementation detail — see `sv-chain doctor` in
 * `@sv-chain/cli`, which checks for exactly this failure mode (traffic visible on
 * the interface, nothing arriving on the bound socket) and names the
 * firewall rather than just hanging.
 */

export interface UdpDatagram {
  readonly data: Uint8Array;
  readonly address: string;
  readonly port: number;
}

export interface UdpTransport {
  send(data: Uint8Array): Promise<void>;
  /** Resolves `null` on timeout, never rejects for a plain timeout. */
  recv(timeoutMs: number): Promise<UdpDatagram | null>;
  /** Discards whatever is already queued; returns how many datagrams were dropped. Optional: callers fall back to a bounded zero-timeout `recv` loop. */
  drain?(): Promise<number>;
  close(): Promise<void>;
}

/** Loopback UDP transport over `node:dgram`, fixed to one remote peer — the shape every live driver and the offline `MockConsole` gate share. */
export class NodeUdpTransport implements UdpTransport {
  readonly #socket: import("node:dgram").Socket;
  readonly #remoteAddress: string;
  readonly #remotePort: number;
  readonly #queue: UdpDatagram[] = [];
  readonly #waiters: Array<(datagram: UdpDatagram | null) => void> = [];
  #closed = false;

  private constructor(socket: import("node:dgram").Socket, remoteAddress: string, remotePort: number) {
    this.#socket = socket;
    this.#remoteAddress = remoteAddress;
    this.#remotePort = remotePort;
    socket.on("message", (data, rinfo) => {
      const datagram: UdpDatagram = { data: new Uint8Array(data), address: rinfo.address, port: rinfo.port };
      const waiter = this.#waiters.shift();
      if (waiter) waiter(datagram);
      else this.#queue.push(datagram);
    });
  }

  static async bind(options: {
    readonly localAddress?: string;
    readonly localPort?: number;
    readonly remoteAddress: string;
    readonly remotePort: number;
  }): Promise<NodeUdpTransport> {
    const dgram = await import("node:dgram");
    const socket = dgram.createSocket("udp4");
    await new Promise<void>((resolve, reject) => {
      socket.once("error", reject);
      socket.bind(options.localPort ?? 0, options.localAddress ?? "127.0.0.1", () => {
        socket.off("error", reject);
        resolve();
      });
    });
    return new NodeUdpTransport(socket, options.remoteAddress, options.remotePort);
  }

  get localPort(): number {
    return this.#socket.address().port;
  }

  async send(data: Uint8Array): Promise<void> {
    if (this.#closed) throw new Error("UDP transport is closed");
    await new Promise<void>((resolve, reject) => {
      this.#socket.send(data, this.#remotePort, this.#remoteAddress, (error) => (error ? reject(error) : resolve()));
    });
  }

  recv(timeoutMs: number): Promise<UdpDatagram | null> {
    const queued = this.#queue.shift();
    if (queued) return Promise.resolve(queued);
    if (this.#closed) return Promise.resolve(null);
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const index = this.#waiters.indexOf(settle);
        if (index !== -1) this.#waiters.splice(index, 1);
        resolve(null);
      }, timeoutMs);
      const settle = (datagram: UdpDatagram | null): void => {
        clearTimeout(timer);
        resolve(datagram);
      };
      this.#waiters.push(settle);
    });
  }

  async drain(): Promise<number> {
    const dropped = this.#queue.length;
    this.#queue.length = 0;
    return dropped;
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    for (const waiter of this.#waiters.splice(0)) waiter(null);
    await new Promise<void>((resolve) => this.#socket.close(() => resolve()));
  }
}
