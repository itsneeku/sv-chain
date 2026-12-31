import type { MacAddress } from '../radio/driver.ts';

/** A minimal 14-byte Ethernet header, so `@sv-chain/pia`'s `udp.parseIpv4UdpFrame` (built for a full
 * captured frame) can read a `Station.frames()`/outgoing `InboundFrame` payload, which carries the
 * IPv4 packet alone. */
export function withEthernetHeader(source: MacAddress, target: MacAddress, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(14 + payload.length);
  out.set(target, 0);
  out.set(source, 6);
  out[12] = 0x08;
  out[13] = 0x00;
  out.set(payload, 14);
  return out;
}
