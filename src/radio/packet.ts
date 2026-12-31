/**
 * An `AF_PACKET`/`SOCK_RAW` socket bound to one interface, opened through a `SocketProvider`.
 * Used two ways: on a monitor vif it carries radiotap-wrapped 802.11 frames (for `scan()`);
 * on the station vif it carries plain Ethernet frames, because a managed-mode netdev's own
 * driver already did the 802.11 framing and CCMP on the station side of this card.
 */

import type { SocketProvider } from './socket-provider.ts';

const AF_PACKET = 17;
const SOCK_RAW = 3;
const ETH_P_ALL = 0x0003;

export function htons(v: number): number {
  return ((v & 0xff) << 8) | ((v >> 8) & 0xff);
}

/** `protocolHtons` is already `htons(ETH_P_ALL)` — a host-order number whose bytes, written
 * host (little)-endian, equal the big-endian wire value `sll_protocol` must carry. Passing
 * the un-swapped value here, or writing it big-endian, both silently invert it: there is no
 * compiler to catch that mistake in a raw byte buffer, so it is spelled out here instead. */
export function encodeSockaddrLl(ifindex: number, protocolHtons: number): Uint8Array {
  const out = new Uint8Array(20);
  const view = new DataView(out.buffer);
  view.setUint16(0, AF_PACKET, true); // sll_family (host order)
  view.setUint16(2, protocolHtons, true);
  view.setInt32(4, ifindex, true); // sll_ifindex
  // sll_hatype, sll_pkttype, sll_halen, sll_addr[8] left zero
  return out;
}

export class PacketSocket {
  private readonly client: SocketProvider;
  private readonly handle: number;

  private constructor(client: SocketProvider, handle: number) {
    this.client = client;
    this.handle = handle;
  }

  static async bind(client: SocketProvider, ifindex: number): Promise<PacketSocket> {
    const protocol = htons(ETH_P_ALL);
    const handle = await client.open(AF_PACKET, SOCK_RAW, protocol);
    await client.bind(handle, encodeSockaddrLl(ifindex, protocol));
    return new PacketSocket(client, handle);
  }

  /** Every Ethernet (or, on a monitor vif, radiotap) frame this socket receives, in order. */
  onFrame(listener: (data: Uint8Array) => void): () => void {
    return this.client.onData(this.handle, listener);
  }

  /** Fires if the fd dies on its own — the vif it was bound to was deleted, say. */
  onClosed(listener: () => void): () => void {
    return this.client.onClosed(this.handle, listener);
  }

  async send(data: Uint8Array): Promise<number> {
    return this.client.send(this.handle, data);
  }

  async close(): Promise<void> {
    await this.client.closeHandle(this.handle);
  }
}
