import { createHmac } from 'node:crypto';
import { StreamIn, StreamOut } from '../wire/index.ts';

export interface ChallengeRequest {
  flags: number;
  token: bigint;
  nonce: bigint;
  deviceId: bigint;
  /** Only present on Switch 2. */
  unk: Uint8Array;
  params1: bigint[];
  params2: bigint[];
}

export function emptyChallengeRequest(): ChallengeRequest {
  return { flags: 0, token: 0n, nonce: 0n, deviceId: 0n, unk: new Uint8Array(16), params1: [], params2: [] };
}

function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac('sha256', key).update(data).digest());
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function encodeChallengeRequest(req: ChallengeRequest, key: Uint8Array): Uint8Array {
  const stream = new StreamOut('<');
  stream.u8(0);
  stream.u8(0);
  stream.u8(req.params1.length);
  stream.u8(req.params2.length);
  stream.u8(req.flags);
  stream.pad(3);

  stream.u64(req.token);
  stream.u64(req.nonce);
  stream.u64(req.deviceId);
  stream.write(req.unk);

  stream.pad(0x60);

  for (const v of req.params1) stream.u64(v);
  stream.pad(8 * (8 - req.params1.length));

  for (const v of req.params2) stream.u64(v);
  stream.pad(8 * (64 - req.params2.length));

  const body = stream.get();
  const mac = hmacSha256(key, body);

  const out = new StreamOut('<');
  out.u32(0);
  out.write(mac);
  out.pad(12);
  out.write(body);
  return out.get();
}

export function decodeChallengeRequest(data: Uint8Array, key: Uint8Array): ChallengeRequest {
  if (data.length !== 0x300) throw new Error('Challenge request has wrong size');

  const stream = new StreamIn(data, '<');
  stream.pad(4);
  const mac = stream.read(32);
  stream.pad(12);
  const body = stream.read(0x2d0);

  if (!bytesEqual(mac, hmacSha256(key, body))) {
    throw new Error('Challenge request has wrong HMAC');
  }

  const bodyStream = new StreamIn(body, '<');
  bodyStream.pad(2);
  const n1 = bodyStream.u8();
  const n2 = bodyStream.u8();
  const flags = bodyStream.u8();
  bodyStream.pad(3);

  const token = bodyStream.u64();
  const nonce = bodyStream.u64();
  const deviceId = bodyStream.u64();
  const unk = bodyStream.read(16);

  bodyStream.pad(0x60);

  const params1: bigint[] = [];
  for (let i = 0; i < 8; i++) params1.push(bodyStream.u64());
  const params2: bigint[] = [];
  for (let i = 0; i < 8; i++) params2.push(bodyStream.u64());

  return { flags, token, nonce, deviceId, unk, params1: params1.slice(0, n1), params2: params2.slice(0, n2) };
}

export interface ChallengeResponse {
  flags: number;
  nonce: bigint;
  deviceId: bigint;
  deviceIdHost: bigint;
  unk: Uint8Array;
  unkHost: Uint8Array;
}

export function emptyChallengeResponse(): ChallengeResponse {
  return {
    flags: 0,
    nonce: 0n,
    deviceId: 0n,
    deviceIdHost: 0n,
    unk: new Uint8Array(16),
    unkHost: new Uint8Array(16),
  };
}

export function encodeChallengeResponse(resp: ChallengeResponse, key: Uint8Array): Uint8Array {
  const stream = new StreamOut('<');
  stream.u8(0);
  stream.u8(0);
  stream.pad(2);
  stream.u32(resp.flags);
  stream.u64(resp.nonce);
  stream.u64(resp.deviceId);
  stream.u64(resp.deviceIdHost);
  stream.write(resp.unk);
  stream.write(resp.unkHost);
  stream.pad(0x90);

  const body = stream.get();
  const mac = hmacSha256(key, body);

  const out = new StreamOut('<');
  out.u32(0);
  out.write(mac);
  out.pad(12);
  out.write(body);
  return out.get();
}

export function decodeChallengeResponse(data: Uint8Array, key: Uint8Array): ChallengeResponse {
  if (data.length !== 0x100) throw new Error('Challenge response has wrong size');

  const stream = new StreamIn(data, '<');
  stream.pad(4);
  const mac = stream.read(32);
  stream.pad(12);
  const body = stream.read(0xd0);

  if (!bytesEqual(mac, hmacSha256(key, body))) {
    throw new Error('Challenge response has wrong HMAC');
  }

  const bodyStream = new StreamIn(body, '<');
  bodyStream.pad(4);
  const flags = bodyStream.u32();
  const nonce = bodyStream.u64();
  const deviceId = bodyStream.u64();
  const deviceIdHost = bodyStream.u64();
  const unk = bodyStream.read(16);
  const unkHost = bodyStream.read(16);
  bodyStream.pad(0x90);

  return { flags, nonce, deviceId, deviceIdHost, unk, unkHost };
}
