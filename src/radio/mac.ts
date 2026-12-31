/** Parse/format helpers for `driver.ts`'s `MacAddress` (a branded 6-byte `Uint8Array`). */

import type { MacAddress } from './driver.ts';

export const BROADCAST_MAC = parseMac('ff:ff:ff:ff:ff:ff');

export function parseMac(s: string): MacAddress {
  const parts = s.split(':');
  if (parts.length !== 6) throw new Error(`bad MAC address: ${s}`);
  const out = new Uint8Array(6);
  for (let i = 0; i < 6; i++) out[i] = Number.parseInt(parts[i]!, 16);
  return out as MacAddress;
}

export function macFromBytes(bytes: Uint8Array, offset = 0): MacAddress {
  if (bytes.length - offset < 6) throw new Error('not enough bytes for a MAC address');
  return bytes.slice(offset, offset + 6) as MacAddress;
}

export function formatMac(mac: MacAddress): string {
  return Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join(':');
}
