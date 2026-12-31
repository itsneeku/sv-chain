import { createCipheriv, createDecipheriv } from 'node:crypto';
import { StreamIn, StreamOut } from '../wire/index.ts';
import { decodeNetworkId, emptyNetworkId, encodeNetworkId, PLATFORM_NX, type NetworkId } from './network.ts';
import type { KeyDerivation } from './key-derivation.ts';

export const AUTH_SUCCESS = 0;
export const AUTH_DENIED_BY_POLICY = 1;
export const AUTH_MALFORMED_REQUEST = 2;
export const AUTH_TIMEOUT = 3;
export const AUTH_INVALID_VERSION = 4;
export const AUTH_UNEXPECTED = 5;
export const AUTH_CHALLENGE_FAILURE = 6;

export const AUTH_FORMAT_PLAIN = 0;
export const AUTH_FORMAT_AES_GCM = 1;

export class AuthenticationError extends Error {
  readonly statusCode: number;
  constructor(statusCode: number) {
    super(`Authentication failed with status ${statusCode}`);
    this.statusCode = statusCode;
  }
}

export interface AuthenticationRequest {
  kind: 'request';
  username: Uint8Array;
  appVersion: number;
  platform: number;
  challenge: Uint8Array;
}

export function emptyAuthenticationRequest(): AuthenticationRequest {
  return { kind: 'request', username: new Uint8Array(0), appVersion: 0, platform: PLATFORM_NX, challenge: new Uint8Array(0) };
}

export function encodeAuthenticationRequest(req: AuthenticationRequest, version: number): Uint8Array {
  const stream = new StreamOut('>');
  const name = req.username;
  stream.write(name);
  stream.pad(Math.max(0, 32 - name.length));
  stream.u16(req.appVersion);
  stream.u8(req.platform);
  stream.pad(29);

  if (version >= 3) {
    stream.pad(0x24);
    stream.write(req.challenge);
  }
  return stream.get();
}

export function decodeAuthenticationRequest(data: Uint8Array, version: number): AuthenticationRequest {
  const stream = new StreamIn(data, '>');
  const username = rstripNul(stream.read(32));
  const appVersion = stream.u16();
  const platform = stream.u8();
  stream.pad(29);

  let challenge: Uint8Array = new Uint8Array(0);
  if (version >= 3) {
    stream.pad(0x24);
    if (!stream.eof()) challenge = stream.read(0x300);
  }
  return { kind: 'request', username, appVersion, platform, challenge };
}

export interface AuthenticationResponse {
  kind: 'response';
  platform: number;
  challenge: Uint8Array;
}

export function emptyAuthenticationResponse(): AuthenticationResponse {
  return { kind: 'response', platform: PLATFORM_NX, challenge: new Uint8Array(0) };
}

export function encodeAuthenticationResponse(resp: AuthenticationResponse, version: number): Uint8Array {
  const stream = new StreamOut('>');
  if (version >= 3) {
    stream.u8(resp.platform);
    stream.pad(0x83);
    stream.write(resp.challenge);
  }
  return stream.get();
}

export function decodeAuthenticationResponse(data: Uint8Array, version: number): AuthenticationResponse {
  const stream = new StreamIn(data, '>');
  let platform = PLATFORM_NX;
  let challenge: Uint8Array = new Uint8Array(0);
  if (version >= 3) {
    platform = stream.u8();
    stream.pad(0x83);
    if (!stream.eof()) challenge = stream.read(0x100);
  }
  return { kind: 'response', platform, challenge };
}

function rstripNul(data: Uint8Array): Uint8Array {
  let end = data.length;
  while (end > 0 && data[end - 1] === 0) end--;
  return data.slice(0, end);
}

export type AuthenticationPayload = AuthenticationRequest | AuthenticationResponse;

export interface AuthenticationFrame {
  version: number;
  statusCode: number;
  networkId: NetworkId;
  serverRandom: Uint8Array;
  clientRandom: Uint8Array;
  payload: AuthenticationPayload;
}

export function newAuthenticationFrame(): AuthenticationFrame {
  return {
    version: 0,
    statusCode: 0,
    networkId: emptyNetworkId(),
    serverRandom: new Uint8Array(16),
    clientRandom: new Uint8Array(16),
    payload: emptyAuthenticationRequest(),
  };
}

function expectedFormat(protocol: number): number {
  return protocol === 1 ? AUTH_FORMAT_PLAIN : AUTH_FORMAT_AES_GCM;
}

function encryptAesGcm(key: Uint8Array, header: Uint8Array, payload: Uint8Array): { ciphertext: Uint8Array; tag: Uint8Array } {
  const cipher = createCipheriv('aes-128-gcm', key, header.slice(0, 12));
  cipher.setAAD(header);
  const ciphertext = concat(cipher.update(payload), cipher.final());
  return { ciphertext, tag: cipher.getAuthTag() };
}

function decryptAesGcm(key: Uint8Array, header: Uint8Array, payload: Uint8Array, tag: Uint8Array): Uint8Array {
  const decipher = createDecipheriv('aes-128-gcm', key, header.slice(0, 12));
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  return concat(decipher.update(payload), decipher.final());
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

export function encodeAuthenticationFrame(frame: AuthenticationFrame, keyDerivation: KeyDerivation, protocol: number): Uint8Array {
  let payload =
    frame.payload.kind === 'request'
      ? encodeAuthenticationRequest(frame.payload, frame.version)
      : encodeAuthenticationResponse(frame.payload, frame.version);

  const stream = new StreamOut('>');
  stream.u24(0x0022aa); // Nintendo
  stream.u16(0x102); // Authentication frame
  stream.pad(1);

  const substream = new StreamOut('>');
  substream.u8(frame.version);
  substream.u8(payload.length & 0xff);
  substream.u8(frame.statusCode);
  substream.u8(frame.payload.kind === 'response' ? 1 : 0);
  substream.u8(payload.length >> 8);
  substream.u8(expectedFormat(protocol));
  substream.pad(2);

  substream.write(encodeNetworkId(frame.networkId, '<'));
  substream.write(frame.serverRandom);
  substream.write(frame.clientRandom);

  const header = substream.get();
  stream.write(header);

  if (protocol === 3) {
    const key = keyDerivation.deriveAuthenticationKey(frame.clientRandom);
    const { ciphertext, tag } = encryptAesGcm(key, header, payload);
    stream.write(tag);
    payload = ciphertext;
  }

  stream.write(payload);
  return stream.get();
}

export function decodeAuthenticationFrame(data: Uint8Array, keyDerivation: KeyDerivation, protocol: number): AuthenticationFrame {
  const stream = new StreamIn(data, '>');
  if (stream.u24() !== 0x0022aa) throw new Error('Data frame has wrong OUI');
  if (stream.u16() !== 0x102) throw new Error('Data frame is not an authentication frame');
  stream.pad(1);

  const header = stream.peek(0x48);

  const version = stream.u8();
  const sizeLo = stream.u8();
  const statusCode = stream.u8();
  const isResponse = stream.u8();
  const sizeHi = stream.u8();
  const format = stream.u8();
  stream.pad(2);

  if (format !== expectedFormat(protocol)) {
    throw new Error('Authentication frame has wrong format for the current protocol');
  }

  const networkId = decodeNetworkId(stream.read(32), '<');
  const serverRandom = stream.read(16);
  const clientRandom = stream.read(16);

  let tag: Uint8Array = new Uint8Array(0);
  if (format === AUTH_FORMAT_AES_GCM) tag = stream.read(16);

  const size = (sizeHi << 8) | sizeLo;
  if (stream.available() !== size) throw new Error('Authentication frame has wrong size');

  let body: Uint8Array = stream.read(size);
  if (format === AUTH_FORMAT_AES_GCM) {
    const key = keyDerivation.deriveAuthenticationKey(clientRandom);
    body = decryptAesGcm(key, header, body, tag);
  }

  const payload = isResponse ? decodeAuthenticationResponse(body, version) : decodeAuthenticationRequest(body, version);

  return { version, statusCode, networkId, serverRandom, clientRandom, payload };
}
