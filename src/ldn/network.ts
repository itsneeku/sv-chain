import { StreamIn, StreamOut, type MacAddress, ZERO_MAC } from '../wire/index.ts';

export const ACCEPT_ALL = 0;
export const ACCEPT_NONE = 1;
export const ACCEPT_BLACKLIST = 2;
export const ACCEPT_WHITELIST = 3;

export const PLATFORM_NX = 0;
export const PLATFORM_OUNCE = 1;

export const SECURITY_MODE_PROD = 1; // Everything is encrypted
export const SECURITY_MODE_DEBUG = 2; // Advertisement frames are encrypted, data frames not
export const SECURITY_MODE_SYSTEM_DEBUG = 3; // No advertisement or data frames are encrypted

export const DISCONNECT_NETWORK_DESTROYED = 3;
export const DISCONNECT_NETWORK_DESTROYED_FORCEFULLY = 4;
export const DISCONNECT_STATION_REJECTED_BY_HOST = 5;
export const DISCONNECT_CONNECTION_LOST = 6;

export const CHANNEL_BANDS: ReadonlyMap<number, number> = new Map([
  [1, 2],
  [6, 2],
  [11, 2],
  [36, 5],
  [40, 5],
  [44, 5],
  [48, 5],
]);

/** 32-byte wire struct: local communication id, scene id, SSID. */
export interface NetworkId {
  localCommunicationId: bigint;
  sceneId: number;
  ssid: Uint8Array;
}

export function emptyNetworkId(): NetworkId {
  return { localCommunicationId: 0n, sceneId: 0, ssid: new Uint8Array(16) };
}

export function encodeNetworkId(id: NetworkId, endian: '<' | '>'): Uint8Array {
  const stream = new StreamOut(endian);
  stream.u64(id.localCommunicationId);
  stream.pad(2);
  stream.u16(id.sceneId);
  stream.pad(4);
  stream.write(id.ssid);
  return stream.get();
}

export function decodeNetworkId(data: Uint8Array, endian: '<' | '>'): NetworkId {
  const stream = new StreamIn(data, endian);
  const localCommunicationId = stream.u64();
  stream.pad(2);
  const sceneId = stream.u16();
  stream.pad(4);
  const ssid = stream.read(16);
  return { localCommunicationId, sceneId, ssid };
}

export interface ParticipantInfo {
  ipAddress: string;
  macAddress: MacAddress;
  connected: boolean;
  name: Uint8Array;
  appVersion: number;
  platform: number;
}

export function ipToBytes(address: string): Uint8Array {
  const parts = address.split('.');
  if (parts.length !== 4) throw new Error(`Invalid IPv4 address: ${address}`);
  return Uint8Array.from(parts, (p) => {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) throw new Error(`Invalid IPv4 address: ${address}`);
    return n;
  });
}

export function bytesToIp(bytes: Uint8Array): string {
  return Array.from(bytes.slice(0, 4)).join('.');
}

export function emptyParticipant(): ParticipantInfo {
  return {
    ipAddress: '0.0.0.0',
    macAddress: ZERO_MAC,
    connected: false,
    name: new Uint8Array(0),
    appVersion: 0,
    platform: PLATFORM_NX,
  };
}
