import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { StreamIn, StreamOut, macAddress } from '../wire/index.ts';
import {
  SECURITY_MODE_PROD,
  bytesToIp,
  decodeNetworkId,
  emptyNetworkId,
  emptyParticipant,
  encodeNetworkId,
  ipToBytes,
  type NetworkId,
  type ParticipantInfo,
} from './network.ts';
import type { KeyDerivation } from './key-derivation.ts';

export const ADVERTISE_FORMAT_PLAIN = 1;
export const ADVERTISE_FORMAT_AES_CTR = 2;
export const ADVERTISE_FORMAT_AES_GCM = 3;

export interface AdvertisementInfo {
  serverRandom: Uint8Array;
  securityMode: number;
  stationAcceptPolicy: number;
  appVersion: number;
  // Band and channel were added in 20.0.0
  band: number;
  channel: number;
  maxParticipants: number;
  numParticipants: number;
  participants: ParticipantInfo[];
  applicationData: Uint8Array;
  // The challenge was added in 6.0.0
  challenge: bigint;
}

export function emptyAdvertisementInfo(): AdvertisementInfo {
  return {
    serverRandom: new Uint8Array(16),
    securityMode: SECURITY_MODE_PROD,
    stationAcceptPolicy: 0,
    appVersion: 0,
    band: 0,
    channel: 0,
    maxParticipants: 0,
    numParticipants: 0,
    participants: [],
    applicationData: new Uint8Array(0),
    challenge: 0n,
  };
}

function encodeParticipantV1(stream: StreamOut, participant: ParticipantInfo): void {
  const name = participant.name;
  stream.write(ipToBytes(participant.ipAddress));
  stream.write(participant.macAddress);
  stream.bool(participant.connected);
  stream.u8(participant.platform);
  stream.write(name);
  stream.pad(Math.max(0, 32 - name.length));
  stream.u16(participant.appVersion);
  stream.pad(10);
}

function decodeParticipantV1(stream: StreamIn): ParticipantInfo {
  const ipAddress = bytesToIp(stream.read(4));
  const macAddr = macAddress(stream.read(6));
  const connected = stream.bool();
  const platform = stream.u8();
  const name = rstripNul(stream.read(32));
  const appVersion = stream.u16();
  stream.pad(10);
  return { ipAddress, macAddress: macAddr, connected, platform, name, appVersion };
}

function rstripNul(data: Uint8Array): Uint8Array {
  let end = data.length;
  while (end > 0 && data[end - 1] === 0) end--;
  return data.slice(0, end);
}

/** Payload layout for plaintext and AES-CTR advertisements. */
export function encodeAdvertisementInfoV1(info: AdvertisementInfo): Uint8Array {
  const stream = new StreamOut('>');
  stream.write(info.serverRandom);
  stream.u16(info.securityMode);
  stream.u8(info.stationAcceptPolicy);
  stream.pad(1);
  stream.u16((info.band << 10) | info.channel);
  stream.u8(info.maxParticipants);
  stream.u8(info.numParticipants);

  for (const participant of info.participants) encodeParticipantV1(stream, participant);

  const padding = Math.max(0, 384 - info.applicationData.length);

  stream.pad(2);
  stream.u16(info.applicationData.length);
  stream.write(info.applicationData);
  stream.pad(padding);
  stream.pad(412);
  stream.u64(info.challenge);
  return stream.get();
}

export function decodeAdvertisementInfoV1(data: Uint8Array): AdvertisementInfo {
  const stream = new StreamIn(data, '>');

  const info = emptyAdvertisementInfo();
  info.serverRandom = stream.read(16);
  info.securityMode = stream.u16();
  info.stationAcceptPolicy = stream.u8();
  stream.pad(1);

  const value = stream.u16();
  info.band = value >> 10;
  info.channel = value & 0x3ff;

  info.maxParticipants = stream.u8();
  info.numParticipants = stream.u8();

  info.participants = [];
  for (let i = 0; i < 8; i++) info.participants.push(decodeParticipantV1(stream));

  info.appVersion = info.participants[0]!.appVersion;

  stream.pad(2);

  const beaconSize = stream.u16();
  const beaconData = stream.read(384);
  info.applicationData = beaconData.slice(0, beaconSize);

  stream.pad(412);

  info.challenge = stream.u64();
  return info;
}

/** Payload layout for AES-GCM advertisements. */
export function encodeAdvertisementInfoV2(info: AdvertisementInfo): Uint8Array {
  const stream = new StreamOut('>');
  stream.write(info.serverRandom);
  stream.u64(info.challenge);
  stream.u8(info.securityMode);
  stream.u8(info.stationAcceptPolicy);
  stream.u16(info.appVersion);
  stream.pad(8);
  stream.u16((info.band << 10) | info.channel);
  stream.u8(info.maxParticipants);
  stream.u8(info.numParticipants);

  info.participants.forEach((participant, index) => {
    if (!participant.connected) return;
    const name = participant.name;
    stream.write(ipToBytes(participant.ipAddress));
    stream.write(participant.macAddress);
    stream.u8(index);
    stream.u8(participant.platform);
    stream.write(name);
    stream.pad(Math.max(0, 32 - name.length));
    stream.pad(4);
  });

  stream.u16(info.applicationData.length);
  stream.write(info.applicationData);
  return stream.get();
}

export function decodeAdvertisementInfoV2(data: Uint8Array): AdvertisementInfo {
  const stream = new StreamIn(data, '>');

  const info = emptyAdvertisementInfo();
  info.serverRandom = stream.read(16);
  info.challenge = stream.u64();
  info.securityMode = stream.u8();
  info.stationAcceptPolicy = stream.u8();
  info.appVersion = stream.u16();
  stream.pad(8);

  const value = stream.u16();
  info.band = value >> 10;
  info.channel = value & 0x3ff;

  info.maxParticipants = stream.u8();
  info.numParticipants = stream.u8();

  info.participants = Array.from({ length: 8 }, () => emptyParticipant());
  for (let i = 0; i < info.numParticipants; i++) {
    const ipAddress = bytesToIp(stream.read(4));
    const macAddr = macAddress(stream.read(6));
    const index = stream.u8();
    const platform = stream.u8();
    const name = rstripNul(stream.read(32));
    stream.pad(4);

    const participant: ParticipantInfo = {
      ipAddress,
      macAddress: macAddr,
      platform,
      name,
      connected: true,
      appVersion: info.appVersion,
    };
    if (index < info.participants.length) info.participants[index] = participant;
  }

  info.applicationData = stream.read(stream.u16());
  return info;
}

export interface AdvertisementFrame {
  networkId: NetworkId;
  version: number;
  format: number;
  nonce: Uint8Array;
  payload: AdvertisementInfo;
}

export function newAdvertisementFrame(): AdvertisementFrame {
  return {
    networkId: emptyNetworkId(),
    version: 0,
    format: ADVERTISE_FORMAT_AES_GCM,
    nonce: new Uint8Array(0),
    payload: emptyAdvertisementInfo(),
  };
}

function payloadEncoder(format: number): {
  encode: (info: AdvertisementInfo) => Uint8Array;
  decode: (data: Uint8Array) => AdvertisementInfo;
} {
  if (format === ADVERTISE_FORMAT_AES_GCM) {
    return { encode: encodeAdvertisementInfoV2, decode: decodeAdvertisementInfoV2 };
  }
  return { encode: encodeAdvertisementInfoV1, decode: decodeAdvertisementInfoV1 };
}

function deriveKey(keyDerivation: KeyDerivation, networkId: NetworkId): Uint8Array {
  return keyDerivation.deriveAdvertiseKey(encodeNetworkId(networkId, '>'));
}

function encryptAesCtr(key: Uint8Array, nonce: Uint8Array, payload: Uint8Array): Uint8Array {
  const iv = new Uint8Array(16);
  iv.set(nonce, 0);
  const cipher = createCipheriv('aes-128-ctr', key, iv);
  return concat(cipher.update(payload), cipher.final());
}

function decryptAesCtr(key: Uint8Array, nonce: Uint8Array, payload: Uint8Array): Uint8Array {
  const iv = new Uint8Array(16);
  iv.set(nonce, 0);
  const decipher = createDecipheriv('aes-128-ctr', key, iv);
  return concat(decipher.update(payload), decipher.final());
}

function encryptAesGcm(key: Uint8Array, nonce: Uint8Array, header: Uint8Array, payload: Uint8Array): Uint8Array {
  const iv = concat(nonce, new Uint8Array(8));
  const cipher = createCipheriv('aes-128-gcm', key, iv);
  cipher.setAAD(header);
  const ciphertext = concat(cipher.update(payload), cipher.final());
  return concat(cipher.getAuthTag(), ciphertext);
}

function decryptAesGcm(key: Uint8Array, nonce: Uint8Array, header: Uint8Array, payload: Uint8Array): Uint8Array {
  const iv = concat(nonce, new Uint8Array(8));
  const tag = payload.slice(0, 16);
  const ciphertext = payload.slice(16);
  const decipher = createDecipheriv('aes-128-gcm', key, iv);
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  return concat(decipher.update(ciphertext), decipher.final());
}

function concat(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

export function encodeAdvertisementFrame(frame: AdvertisementFrame, keyDerivation: KeyDerivation): Uint8Array {
  const stream = new StreamOut('>');
  stream.u8(0x7f); // Vendor-specific
  stream.u24(0x0022aa); // Nintendo

  stream.u8(4); // LDN
  stream.pad(1);
  stream.u16(0x101); // Advertisement frame
  stream.pad(4);

  const encoder = payloadEncoder(frame.format);
  let plaintext = encoder.encode(frame.payload);
  const plaintextLen = plaintext.length;

  const substream = new StreamOut('>');
  substream.write(encodeNetworkId(frame.networkId, '>'));
  substream.u8(frame.version);
  substream.u8(frame.format);
  substream.u16(plaintextLen);
  substream.write(frame.nonce);
  const header = substream.get();

  if (frame.format === ADVERTISE_FORMAT_PLAIN || frame.format === ADVERTISE_FORMAT_AES_CTR) {
    const data = concat(header, new Uint8Array(32), plaintext);
    const sha = createHash('sha256').update(data).digest();
    plaintext = concat(sha, plaintext);
  }

  const key = deriveKey(keyDerivation, frame.networkId);
  let ciphertext: Uint8Array;
  if (frame.format === ADVERTISE_FORMAT_PLAIN) {
    ciphertext = plaintext;
  } else if (frame.format === ADVERTISE_FORMAT_AES_CTR) {
    ciphertext = encryptAesCtr(key, frame.nonce, plaintext);
  } else if (frame.format === ADVERTISE_FORMAT_AES_GCM) {
    ciphertext = encryptAesGcm(key, frame.nonce, header, plaintext);
  } else {
    throw new Error('An invalid advertisement format was specified');
  }

  stream.write(header);
  stream.write(ciphertext);
  return stream.get();
}

export function decodeAdvertisementFrame(data: Uint8Array, keyDerivation: KeyDerivation, protocol: number): AdvertisementFrame {
  const stream = new StreamIn(data, '>');
  if (stream.u8() !== 0x7f) throw new Error('Action frame is not vendor-specific');
  if (stream.u24() !== 0x0022aa) throw new Error('Action frame has wrong OUI');

  if (stream.u8() !== 4) throw new Error('Action frame is not for LDN');

  stream.pad(1);
  if (stream.u16() !== 0x101) throw new Error('Action frame is not an advertisement frame');
  stream.pad(4);

  const header = stream.peek(0x28);

  const networkId = decodeNetworkId(stream.read(32), '>');

  const version = stream.u8();
  if (version !== 2 && version !== 3 && version !== 4) {
    throw new Error('Advertisement frame has unsupported version number');
  }

  const format = stream.u8();

  const expectedFormat = protocol !== 1 ? ADVERTISE_FORMAT_AES_GCM : ADVERTISE_FORMAT_AES_CTR;

  if (format !== ADVERTISE_FORMAT_PLAIN && format !== expectedFormat) {
    throw new Error('Advertisement frame has invalid encryption algorithm for the current protocol');
  }

  const size = stream.u16();

  if (format === ADVERTISE_FORMAT_PLAIN || format === ADVERTISE_FORMAT_AES_CTR) {
    if (size !== 0x500) throw new Error('Advertisement frame has unexpected size field');
  }

  const nonce = stream.read(4);
  const key = deriveKey(keyDerivation, networkId);

  let plaintext: Uint8Array;
  if (format === ADVERTISE_FORMAT_PLAIN) {
    plaintext = stream.read(32 + size);
  } else if (format === ADVERTISE_FORMAT_AES_CTR) {
    plaintext = decryptAesCtr(key, nonce, stream.read(32 + size));
  } else if (format === ADVERTISE_FORMAT_AES_GCM) {
    plaintext = decryptAesGcm(key, nonce, header, stream.read(16 + size));
  } else {
    throw new Error('Advertisement frame has invalid encryption algorithm');
  }

  if (format === ADVERTISE_FORMAT_PLAIN || format === ADVERTISE_FORMAT_AES_CTR) {
    const sha = plaintext.slice(0, 32);
    plaintext = plaintext.slice(32);
    const check = concat(header, new Uint8Array(32), plaintext);
    if (!bytesEqual(createHash('sha256').update(check).digest(), sha)) {
      throw new Error('Advertisement frame has wrong SHA-256 hash');
    }
  }

  const payload = payloadEncoder(format).decode(plaintext);

  return { networkId, version, format, nonce, payload };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
