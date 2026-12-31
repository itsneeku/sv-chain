import type { MacAddress } from '../radio/driver.ts';

export type { MacAddress };

const HEX_PAIR = /^[0-9a-fA-F]{2}$/;

export function macAddress(bytes: Uint8Array): MacAddress {
  if (bytes.length !== 6) throw new Error(`Invalid MAC address: ${hexOf(bytes)}`);
  return bytes as MacAddress;
}

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export const ZERO_MAC: MacAddress = macAddress(new Uint8Array(6));
export const BROADCAST_MAC: MacAddress = macAddress(new Uint8Array(6).fill(0xff));

export function parseMac(text: string): MacAddress {
  const fields = text.split(':');
  if (fields.length !== 6 || !fields.every((f) => HEX_PAIR.test(f))) {
    throw new Error(`Invalid MAC address: ${text}`);
  }
  return macAddress(Uint8Array.from(fields, (f) => parseInt(f, 16)));
}

export function macToString(address: MacAddress): string {
  return Array.from(address, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join(':');
}

export function macEquals(a: MacAddress, b: MacAddress): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** A string key for use where a MacAddress must be a Map/Set key (value, not reference, equality). */
export function macKey(address: MacAddress): string {
  return macToString(address);
}
