/**
 * A `UdpTransport` that carries the worker-loop's plain UDP over an ESP32 board instead of a host
 * kernel socket.
 *
 * Why this exists at all: on the Linux path the resident worker's plain-UDP leg (upload sprays,
 * the LPUP marker, the self-test, then the whole engine ladder) rides a real `dgram` socket bound
 * to our link-local address — `NodeUdpTransport`. The board has no host interface and no address
 * to bind, so that socket's `bind()` fails with EADDRNOTAVAIL and the chain stops before the ACK
 * overflow. pokeldn hit the same wall and built a userspace IP/UDP stack; `src/pia/udp.ts` already
 * ported the *builder* half (that is how Pia works over the board). This is the socket half: build
 * IPv4/UDP with that module and hand each packet to the board as an Ethernet frame (ETH_TX),
 * demultiplex the board's inbound Ethernet frames (RX_ETH) by UDP port.
 *
 * It taps the board's frame stream through a *second* subscription on the same serial link, not
 * through `Station.frames()`. The Pia session (`GuestSession`) is the sole consumer of
 * `Station.frames()`, and the two must not steal frames from each other; the link's subscription is
 * a broadcast, so both see every frame. The two then filter disjoint traffic — the Pia session
 * takes UDP port 12345, this transport takes our own reply port — so neither acts on the other's.
 *
 * NEVER RUN AGAINST A BOARD. No board exists; nothing here has moved a packet. The framing it
 * reuses is byte-diffed, but that a real board delivers these datagrams end to end is unproven.
 */

import type { UdpDatagram, UdpTransport } from '../engine/udp.ts';
import { buildUdp, parseIpv4UdpFrame } from '../pia/udp.ts';

/** The board-side plumbing a transport needs, so the transport itself owns no ESP32 detail and can
 * be driven by a test's fake endpoint. `Esp32Station.openLoopTransport` supplies the real one. */
export interface Esp32LoopEndpoint {
  /** Hands one IPv4 packet (no Ethernet header) to the board as an ETH_TX toward the console. */
  sendIpPacket(ipPacket: Uint8Array): Promise<void>;
  /** Subscribes to every inbound Ethernet frame the board delivers (RX_ETH). Returns unsubscribe. */
  onEthernet(listener: (ethernetFrame: Uint8Array) => void): () => void;
}

export interface Esp32UdpOptions {
  readonly endpoint: Esp32LoopEndpoint;
  /** Our side: the link-local address and reply port the console sends worker datagrams back to. */
  readonly localAddress: string;
  readonly localPort: number;
  /** The console side: where our datagrams go (its loop port). */
  readonly remoteAddress: string;
  readonly remotePort: number;
}

/**
 * The same contract `NodeUdpTransport` fills, over the board. `send` builds one IPv4/UDP packet and
 * hands it to the board; `recv` returns the next inbound datagram addressed to our reply port, with
 * `port` the datagram's UDP *source* port — the bootstrap tells a worker datagram (from the loop
 * port) from an ACK reply (from an ephemeral console port) by exactly that.
 */
export class Esp32UdpTransport implements UdpTransport {
  readonly #endpoint: Esp32LoopEndpoint;
  readonly #localAddress: string;
  readonly #localPort: number;
  readonly #remoteAddress: string;
  readonly #remotePort: number;
  readonly #queue: UdpDatagram[] = [];
  readonly #waiters: Array<(datagram: UdpDatagram | null) => void> = [];
  #unsubscribe: (() => void) | undefined;
  #closed = false;

  constructor(options: Esp32UdpOptions) {
    this.#endpoint = options.endpoint;
    this.#localAddress = options.localAddress;
    this.#localPort = options.localPort;
    this.#remoteAddress = options.remoteAddress;
    this.#remotePort = options.remotePort;
    this.#unsubscribe = options.endpoint.onEthernet((frame) => this.#onEthernet(frame));
  }

  #onEthernet(ethernetFrame: Uint8Array): void {
    // Our reply port is the only thing addressed to us; the Pia session owns 12345, and the board
    // hands up broadcast LDN traffic too. Matching our own address and port mirrors the Linux path,
    // which binds the socket to our address specifically (`localAddress: pcIp`).
    const parsed = parseIpv4UdpFrame(ethernetFrame, { dstIp: this.#localAddress, dstPort: this.#localPort });
    if (!parsed) return;
    const datagram: UdpDatagram = { data: parsed.payload.slice(), address: parsed.srcIp, port: parsed.srcPort };
    const waiter = this.#waiters.shift();
    if (waiter) waiter(datagram);
    else this.#queue.push(datagram);
  }

  async send(data: Uint8Array): Promise<void> {
    if (this.#closed) throw new Error('UDP transport is closed');
    const packet = buildUdp(this.#localAddress, this.#remoteAddress, this.#localPort, this.#remotePort, data);
    await this.#endpoint.sendIpPacket(packet);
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
    this.#unsubscribe?.();
    this.#unsubscribe = undefined;
    for (const waiter of this.#waiters.splice(0)) waiter(null);
  }
}
