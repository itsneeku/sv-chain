/**
 * Userspace Ethernet + IPv4 + UDP, both directions: above the radio seam there is no kernel
 * socket, because on iwlwifi the kernel never delivers LDN's link-local traffic to one (and an
 * external ESP32 board has no host kernel path at all), so this package builds and parses the
 * frames itself.
 *
 * The receive half is the live-proven frame parser; the transmit half ports the pure framing
 * functions of pokeldn's `ldn/userspace_ip.py` (`checksum`, `build_ipv4`, `udp_segment`,
 * `build_udp`) — that module's own `Stack`/`UdpSocket`/ARP/reassembly machinery is a userspace TCP/
 * IP stack built on real sockets and threads, and this module makes no OS calls.
 *
 * Dropped for the same reason as `build_ipv4`'s own fragmentation path: every captured UDP payload
 * is at most 1468 bytes (IPv4 + UDP headers bring that to 1496,
 * under the 1500-byte MTU `build_ipv4` fragments at), so this port builds and parses exactly one
 * IPv4 packet per datagram. A payload that needs fragmentation will throw, not silently misframe.
 */

export const ETH_P_IP = 0x0800;
export const ETH_P_ARP = 0x0806;
export const PROTO_UDP = 17;
export const MTU = 1500;

/** The IPv4/UDP ones'-complement checksum, folded to sixteen bits. */
export function checksum(data: Uint8Array): number {
  const padded = data.length % 2 ? concatByte(data) : data;
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  let total = 0;
  for (let i = 0; i < padded.length; i += 2) total += view.getUint16(i, false);
  while (total >>> 16) total = (total & 0xffff) + (total >>> 16);
  return ~total & 0xffff;
}

function concatByte(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length + 1);
  out.set(data);
  return out;
}

function ip4(ip: string): Uint8Array {
  return new Uint8Array(ip.split('.').map((x) => Number(x) & 0xff));
}

/** One IPv4 packet (header + `payload`), unfragmented; throws past the MTU. */
export function buildIpv4(srcIp: string, dstIp: string, protocol: number, payload: Uint8Array, ident = 0): Uint8Array {
  if (20 + payload.length > MTU) {
    throw new RangeError(`${payload.length}-byte IPv4 payload needs fragmentation, which this port does not build`);
  }
  const header = new Uint8Array(20);
  const view = new DataView(header.buffer);
  header[0] = 0x45;
  header[1] = 0;
  view.setUint16(2, 20 + payload.length, false);
  view.setUint16(4, ident & 0xffff, false);
  view.setUint16(6, 0, false);
  header[8] = 64;
  header[9] = protocol;
  view.setUint16(10, 0, false);
  header.set(ip4(srcIp), 12);
  header.set(ip4(dstIp), 16);
  view.setUint16(10, checksum(header), false);
  const out = new Uint8Array(20 + payload.length);
  out.set(header);
  out.set(payload, 20);
  return out;
}

/** The UDP header and `payload`, with its checksum over the IPv4 pseudo-header. */
export function udpSegment(srcIp: string, dstIp: string, srcPort: number, dstPort: number, payload: Uint8Array): Uint8Array {
  const udpLen = 8 + payload.length;
  const pseudo = new Uint8Array(12);
  pseudo.set(ip4(srcIp), 0);
  pseudo.set(ip4(dstIp), 4);
  pseudo[9] = PROTO_UDP;
  new DataView(pseudo.buffer).setUint16(10, udpLen, false);
  const udp = new Uint8Array(8 + payload.length);
  const view = new DataView(udp.buffer);
  view.setUint16(0, srcPort, false);
  view.setUint16(2, dstPort, false);
  view.setUint16(4, udpLen, false);
  view.setUint16(6, 0, false);
  udp.set(payload, 8);
  const combined = new Uint8Array(pseudo.length + udp.length);
  combined.set(pseudo);
  combined.set(udp, pseudo.length);
  const sum = checksum(combined) || 0xffff;
  new DataView(udp.buffer).setUint16(6, sum, false);
  return udp;
}

/** One IPv4 packet carrying a UDP datagram. */
export function buildUdp(srcIp: string, dstIp: string, srcPort: number, dstPort: number, payload: Uint8Array, ident = 0): Uint8Array {
  return buildIpv4(srcIp, dstIp, PROTO_UDP, udpSegment(srcIp, dstIp, srcPort, dstPort, payload), ident);
}

export interface EthernetFrame {
  destination: Uint8Array;
  source: Uint8Array;
  etherType: number;
  payload: Uint8Array;
}

/** One Ethernet II frame: a six-byte destination, source, EtherType, then `payload`. */
export function buildEthernet(destination: Uint8Array, source: Uint8Array, etherType: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(14 + payload.length);
  out.set(destination, 0);
  out.set(source, 6);
  new DataView(out.buffer).setUint16(12, etherType, false);
  out.set(payload, 14);
  return out;
}

/** One Ethernet frame carrying a complete IPv4 UDP datagram. */
export function buildEthernetUdp(
  destination: Uint8Array,
  source: Uint8Array,
  srcIp: string,
  dstIp: string,
  srcPort: number,
  dstPort: number,
  payload: Uint8Array,
  ident = 0,
): Uint8Array {
  return buildEthernet(destination, source, ETH_P_IP, buildUdp(srcIp, dstIp, srcPort, dstPort, payload, ident));
}

export interface ParsedUdpFrame {
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  payload: Uint8Array;
}

export interface ParseIpv4UdpFilter {
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
}

/**
 * One Ethernet frame, or null for anything that is not an unfragmented IPv4 UDP frame, or when a
 * supplied source/destination IP/port filter does not match. 14-byte Ethernet header, IPv4 ihl,
 * 8-byte UDP header, payload sliced by the UDP length field.
 */
export function parseIpv4UdpFrame(rawEth: Uint8Array, filter: ParseIpv4UdpFilter = {}): ParsedUdpFrame | null {
  if (rawEth.length < 42) return null;
  if (rawEth[12] !== 0x08 || rawEth[13] !== 0x00) return null; // IPv4 ethertype
  if (rawEth[23] !== 17) return null; // UDP protocol
  const ihl = ((rawEth[14] as number) & 0x0f) * 4;
  if (ihl < 20 || rawEth.length < 14 + ihl + 8) return null;
  const view = new DataView(rawEth.buffer, rawEth.byteOffset, rawEth.byteLength);
  const frameSrcIp = Array.from(rawEth.subarray(26, 30)).join('.');
  const frameDstIp = Array.from(rawEth.subarray(30, 34)).join('.');
  if (filter.srcIp !== undefined && frameSrcIp !== filter.srcIp) return null;
  if (filter.dstIp !== undefined && frameDstIp !== filter.dstIp) return null;
  const sport = view.getUint16(14 + ihl, false);
  const dport = view.getUint16(14 + ihl + 2, false);
  const ulen = view.getUint16(14 + ihl + 4, false);
  if (ulen < 8) return null;
  if (filter.srcPort !== undefined && sport !== filter.srcPort) return null;
  if (filter.dstPort !== undefined && dport !== filter.dstPort) return null;
  const end = 14 + ihl + ulen;
  const payload = rawEth.subarray(14 + ihl + 8, Math.min(end, rawEth.length));
  return { srcIp: frameSrcIp, srcPort: sport, dstIp: frameDstIp, dstPort: dport, payload };
}
