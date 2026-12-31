/**
 * Pia 6.16-6.30 packet header, version 11, the wire format Scarlet/Violet speaks (port of
 * pokeldn's `ldn/pia6.py`). Header, crypto and framing. The message framing is
 * pia5's unaligned; flag 0x01 means "skip the source variable id check".
 *
 * pia6.py imports its message framing (`parse_messages`/`build_message`, `pad_payload`,
 * `encrypt_payload`/`decrypt_payload`) from the sibling `pia5.py`, which is not itself one of this
 * port's listed sources. Those primitives are folded in here, under the names pia6 uses them, so
 * this module needs nothing pia6.py itself doesn't import.
 *
 * Dropped: `crypto()`/`PiaCrypto` (pia6.py's thin wrapper around `crypto.py`'s zstd-framed Pia
 * 6.32 transport) and the link-code helpers (`link_code_keystream`, `link_code_password`,
 * `link_code_of`, `link_code_game_data`) — both are for Legends Arceus/Z-A's link-code discovery,
 * a different wire variant and a different feature from Violet's port-2 entry. Neither is in
 * `pia6.py`'s own `__all__`.
 */

import { createCipheriv, createDecipheriv } from 'node:crypto';
import { crc32, inflateSync } from 'node:zlib';
import { concat } from './reliable.ts';

export const MAGIC = 0x32ab9864;
export const VERSION = 11;
export const HEADER_SIZE = 0x1c;
export const FOOTER_SIZE_OFF = 0x0b;
export const NONCE_OFF = 0x0c;
export const TAG_OFF = 0x14;
export const CT_OFF = 0x1c;
export const TAG_SIZE = 8;
export const FLAG_ENCRYPTED = 0x80;
/** 0x6f07fc: length - 0x1C must be below this. */
export const MAX_PAYLOAD = 0x5a5;
/** 0x6f0824: the object's packet buffer. */
export const BUFFER_SIZE = 0x5c0;

// 6.16-6.30 message flags; 0x01 marked a destination bitmap at 5.27-5.45.
export const MESSAGE_FLAG_SKIP_SOURCE_CHECK = 0x01;
export const MESSAGE_FLAG_RELAY_ONE = 0x02;
export const MESSAGE_FLAG_RELAY_MANY = 0x04;
export const MESSAGE_FLAG_WAS_RELAYED = 0x08;
export const MESSAGE_FLAG_NO_BUNDLING = 0x10;
export const MESSAGE_FLAG_ZLIB = 0x20;

export class PiaHeader6 {
  dstVar: number;
  srcVar: number;
  packetId: number;
  footerSize: number;
  nonce8: Uint8Array;
  tag: Uint8Array;
  encrypted: boolean;
  version: number;

  constructor(options: {
    dstVar?: number;
    srcVar?: number;
    packetId?: number;
    footerSize?: number;
    nonce8?: Uint8Array;
    tag?: Uint8Array;
    encrypted?: boolean;
    version?: number;
  } = {}) {
    this.dstVar = options.dstVar ?? 0;
    this.srcVar = options.srcVar ?? 0;
    this.packetId = options.packetId ?? 0;
    this.footerSize = options.footerSize ?? 0;
    this.nonce8 = options.nonce8 ?? new Uint8Array(8);
    this.tag = options.tag ?? new Uint8Array(TAG_SIZE);
    this.encrypted = options.encrypted ?? true;
    this.version = options.version ?? VERSION;
  }

  static parse(data: Uint8Array): PiaHeader6 {
    if (data.length < HEADER_SIZE) throw new RangeError(`short packet: ${data.length} bytes`);
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const magic = view.getUint32(0, false);
    if (magic !== MAGIC) throw new RangeError(`not Pia: magic 0x${magic.toString(16).padStart(8, '0')}`);
    const vb = view.getUint8(4);
    return new PiaHeader6({
      dstVar: view.getUint16(5, false),
      srcVar: view.getUint16(7, false),
      packetId: view.getUint16(9, false),
      footerSize: view.getUint8(11),
      nonce8: data.subarray(NONCE_OFF, TAG_OFF),
      tag: data.subarray(TAG_OFF, CT_OFF),
      encrypted: (vb & FLAG_ENCRYPTED) !== 0,
      version: vb & 0x7f,
    });
  }

  pack(): Uint8Array {
    const vb = (this.encrypted ? FLAG_ENCRYPTED : 0) | (this.version & 0x7f);
    const head = new Uint8Array(12);
    const view = new DataView(head.buffer);
    view.setUint32(0, MAGIC, false);
    view.setUint8(4, vb);
    view.setUint16(5, this.dstVar & 0xffff, false);
    view.setUint16(7, this.srcVar & 0xffff, false);
    view.setUint16(9, this.packetId & 0xffff, false);
    view.setUint8(11, this.footerSize & 0xff);
    return concat(head, padTo(this.nonce8, 8), padTo(this.tag, TAG_SIZE));
  }
}

function padTo(data: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  out.set(data.subarray(0, length));
  return out;
}

/** True for a version-11 packet; the version byte separates it from 9, 15 and 16. */
export function isPia6(data: Uint8Array): boolean {
  if (data.length < HEADER_SIZE) return false;
  const magic = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0, false);
  return magic === MAGIC && (data[4]! & 0x7f) === VERSION;
}

/** The encrypted body, between the header and the footer; the tag does not cover the footer. */
export function ciphertext(data: Uint8Array, footerSize?: number): Uint8Array {
  const fs = footerSize ?? (data.length > FOOTER_SIZE_OFF ? (data[FOOTER_SIZE_OFF] as number) : 0);
  const end = fs ? data.length - fs : data.length;
  return data.subarray(CT_OFF, end);
}

/** The recipients' variable ids, one big-endian halfword each. */
export function footer(data: Uint8Array, footerSize?: number): number[] {
  const fs = footerSize ?? (data.length > FOOTER_SIZE_OFF ? (data[FOOTER_SIZE_OFF] as number) : 0);
  if (!fs) return [];
  const raw = data.subarray(data.length - fs);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const out: number[] = [];
  for (let i = 0; i < raw.length - 1; i += 2) out.push(view.getUint16(i, false));
  return out;
}

/**
 * Pad with 0xFF only: a 0x00 is a one-byte header, and zero padding makes the console discard the
 * whole packet.
 */
export const MESSAGE_PAD = new Uint8Array([0xff]);

export interface PiaMessage {
  messageFlags: number;
  protocol: number;
  port: number;
  destination: bigint;
  payload: Uint8Array;
  compressed: boolean;
}

const ALL_FIELDS_PRESENT = 0x7f;

/** One pia5-style message, padded to four bytes: the primitive pia6's own framing builds on. */
function buildMessage5(
  payload: Uint8Array,
  protocol: number,
  options: { port?: number; messageFlags?: number; destination?: bigint; inherit?: boolean } = {},
): Uint8Array {
  const { port = 0, messageFlags = 0, destination = 0n, inherit = false } = options;
  let out: Uint8Array;
  if (inherit) {
    const head = new Uint8Array(3);
    head[0] = 0x02;
    new DataView(head.buffer).setUint16(1, payload.length, false);
    out = concat(head, payload);
  } else {
    const head = new Uint8Array(1 + 1 + 2 + 1 + 3 + 8);
    const view = new DataView(head.buffer);
    head[0] = ALL_FIELDS_PRESENT;
    head[1] = messageFlags & 0xff;
    view.setUint16(2, payload.length, false);
    head[4] = protocol & 0xff;
    head[5] = (port >>> 16) & 0xff;
    head[6] = (port >>> 8) & 0xff;
    head[7] = port & 0xff;
    view.setBigUint64(8, destination, false);
    out = concat(head, payload);
  }
  const pad = (4 - (out.length % 4)) % 4;
  return pad ? concat(out, new Uint8Array(pad)) : out;
}

/** The message's length before alignment, or null if its header omits the size. */
function statedLength(raw: Uint8Array): number | null {
  const present = raw[0] as number;
  let off = 1;
  let size: number | null = null;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  for (const [bit, width] of [
    [0x01, 1],
    [0x02, 2],
    [0x04, 4],
    [0x08, 8],
  ] as const) {
    if (!(present & bit)) continue;
    if (bit === 0x02) size = view.getUint16(off, false);
    off += width;
  }
  return size === null ? null : off + size;
}

export interface BuildMessageOptions {
  port?: number;
  messageFlags?: number;
  destination?: bigint;
  inherit?: boolean | 'port';
}

/**
 * One message, ending where its payload ends: this band does not align to four. `inherit: true`
 * states the size alone; `inherit: 'port'` states size, protocol and port, as a reference host
 * bundles a second message on another port.
 */
export function buildMessage(payload: Uint8Array, protocol: number, options: BuildMessageOptions = {}): Uint8Array {
  const { port = 0, messageFlags = 0, destination = 0n, inherit = false } = options;
  if (inherit === 'port') {
    const head = new Uint8Array(4);
    const view = new DataView(head.buffer);
    head[0] = 0x02 | 0x04;
    view.setUint16(1, payload.length, false);
    head[3] = protocol & 0xff;
    return concat(head, encodeBigEndian(port, 3), payload);
  }
  const raw = buildMessage5(payload, protocol, { port, messageFlags, destination, inherit: Boolean(inherit) });
  const stated = statedLength(raw);
  if (stated === null || stated >= raw.length) return raw;
  return raw.subarray(0, stated);
}

function encodeBigEndian(value: number, bytes: number): Uint8Array {
  const out = new Uint8Array(bytes);
  for (let i = bytes - 1; i >= 0; i--) {
    out[i] = value & 0xff;
    value = Math.floor(value / 256);
  }
  return out;
}

/**
 * `pia5.parse_messages` with no alignment: this band starts the next message where the last
 * ended, and a four-byte walk skips a bundled message.
 */
export function parseMessages(plaintext: Uint8Array): PiaMessage[] {
  const out: PiaMessage[] = [];
  let off = 0;
  let flags = 0;
  let size = 0;
  let protocol = 0;
  let port = 0;
  let destination = 0n;
  const view = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  while (off < plaintext.length) {
    const present = plaintext[off] as number;
    if (present === 0xff || (present === 0 && out.length === 0)) break;
    off += 1;
    if (present & 1) {
      if (off >= plaintext.length) break;
      flags = plaintext[off] as number;
      off += 1;
    }
    if (present & 2) {
      if (off + 2 > plaintext.length) break;
      size = view.getUint16(off, false);
      off += 2;
    }
    if (present & 4) {
      if (off + 4 > plaintext.length) break;
      protocol = plaintext[off] as number;
      port = ((plaintext[off + 1] as number) << 16) | ((plaintext[off + 2] as number) << 8) | (plaintext[off + 3] as number);
      off += 4;
    }
    if (present & 8) {
      if (off + 8 > plaintext.length) break;
      destination = view.getBigUint64(off, false);
      off += 8;
    }
    if (size > plaintext.length - off) break;
    let body = plaintext.subarray(off, off + size);
    let compressed = false;
    if (flags & MESSAGE_FLAG_ZLIB && body.length) {
      try {
        body = new Uint8Array(inflateSync(body));
        compressed = true;
      } catch {
        // Read raw, a zlib payload parses as a plausible header full of nonsense.
      }
    }
    out.push({ messageFlags: flags, protocol, port, destination, payload: body, compressed });
    off += size;
    // pia6 passes align=0 to pia5's parser: this band starts the next message where the last
    // ended, with no four-byte walk (contrast `buildMessage5`, which still pads what it builds).
  }
  return out;
}

export function ldnSessionKey(gameKey: Uint8Array, ssid: Uint8Array): Uint8Array {
  if (gameKey.length !== 16) throw new RangeError(`a Pia game key is sixteen bytes, not ${gameKey.length}`);
  if (!ssid.length) throw new RangeError('the SSID is empty');
  let block: Uint8Array;
  if (ssid.length >= 16) {
    block = ssid.subarray(0, 16);
  } else {
    const reps = Math.floor(16 / ssid.length) + 1;
    const tiled = new Uint8Array(reps * ssid.length);
    for (let i = 0; i < reps; i++) tiled.set(ssid, i * ssid.length);
    block = tiled.subarray(0, 16);
  }
  const cipher = createCipheriv('aes-128-ecb', gameKey, null);
  cipher.setAutoPadding(false);
  return concat(cipher.update(block), cipher.final());
}

/** CRC-32 over the SSID without its first byte. */
export function ldnNetworkId(ssid: Uint8Array): number {
  return crc32(ssid.subarray(1, 16)) >>> 0;
}

export function ipBytes(ip: string | Uint8Array): Uint8Array {
  if (ip instanceof Uint8Array) return ip;
  return new Uint8Array(ip.split('.').map((x) => Number(x) & 0xff));
}

/** `u32be(network_id ^ source_ip)` then the header's nonce. */
export function gcmIv(networkId: number, srcIp: string | Uint8Array, nonce8: Uint8Array): Uint8Array {
  if (nonce8.length !== 8) throw new RangeError(`a Pia header nonce is eight bytes, not ${nonce8.length}`);
  const ipBe = ipBytes(srcIp);
  const ipNum = ((ipBe[0] as number) << 24) | ((ipBe[1] as number) << 16) | ((ipBe[2] as number) << 8) | (ipBe[3] as number);
  const four = (networkId ^ ipNum) >>> 0;
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, four, false);
  return concat(out, nonce8);
}

export interface SessionKeys {
  sessionKey: Uint8Array;
  gameKey: Uint8Array;
  ssid: Uint8Array;
  networkId: number;
}

/** For a network: the session key and the network id both come from its SSID. */
export function sessionKeys(ssid: Uint8Array, gameKey: Uint8Array): SessionKeys {
  return { sessionKey: ldnSessionKey(gameKey, ssid), gameKey, ssid, networkId: ldnNetworkId(ssid) };
}

/** The twelve-byte GCM IV for a version-11 packet. `sourceIp` is the SENDER's LDN address. */
export function packetIv(keys: SessionKeys, sourceIp: string | Uint8Array, nonce8: Uint8Array): Uint8Array {
  return gcmIv(keys.networkId, sourceIp, nonce8);
}

/** 0xFF-pad to a multiple of 16, as Packet::Header::vfunc3 does before encrypting. */
export function padPayload(plaintext: Uint8Array): Uint8Array {
  const pad = (-plaintext.length % 16 + 16) % 16;
  return pad ? concat(plaintext, new Uint8Array(pad).fill(0xff)) : plaintext;
}

/** `[ciphertext, 8-byte tag]`: Pia keeps the first eight bytes of the GCM tag. */
export function encryptPayload(sessionKey: Uint8Array, iv: Uint8Array, plaintext: Uint8Array): [Uint8Array, Uint8Array] {
  const cipher = createCipheriv('aes-128-gcm', sessionKey, iv, { authTagLength: TAG_SIZE });
  const ct = concat(cipher.update(plaintext), cipher.final());
  return [ct, cipher.getAuthTag()];
}

/** Plaintext, or null if the tag does not verify. */
export function decryptPayload(sessionKey: Uint8Array, iv: Uint8Array, ciphertextBytes: Uint8Array, tag: Uint8Array): Uint8Array | null {
  try {
    const decipher = createDecipheriv('aes-128-gcm', sessionKey, iv, { authTagLength: TAG_SIZE });
    decipher.setAuthTag(tag);
    return concat(decipher.update(ciphertextBytes), decipher.final());
  } catch {
    return null;
  }
}

export interface ParsedPacket {
  header: PiaHeader6;
  plaintext: Uint8Array | null;
  footerIds: number[];
}

/** `plaintext` is null if the tag does not verify. */
export function parsePacket(sessionKey: Uint8Array, srcIp: string | Uint8Array, networkId: number, data: Uint8Array): ParsedPacket {
  const header = PiaHeader6.parse(data);
  const footerIds = footer(data, header.footerSize);
  const ct = ciphertext(data, header.footerSize);
  if (!header.encrypted) return { header, plaintext: ct, footerIds };
  const iv = gcmIv(networkId, srcIp, header.nonce8);
  return { header, plaintext: decryptPayload(sessionKey, iv, ct, header.tag), footerIds };
}

export interface BuildPacketOptions {
  dstVar?: number;
  srcVar?: number;
  packetId?: number;
  nonce8?: Uint8Array;
  footerIds?: readonly number[];
}

/**
 * A whole version-11 packet: header, ciphertext, plaintext footer. Give each packet its own
 * `nonce8`; `footerIds` are the recipients' variable ids for a multi-station packet.
 */
export function buildPacket(
  sessionKey: Uint8Array,
  networkId: number,
  srcIp: string | Uint8Array,
  plaintext: Uint8Array,
  options: BuildPacketOptions = {},
): Uint8Array {
  const { dstVar = 0, srcVar = 0, packetId = 0, nonce8 = new Uint8Array(8), footerIds = [] } = options;
  const tailParts: Uint8Array[] = footerIds.map((v) => {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v & 0xffff, false);
    return b;
  });
  const tail = concat(...tailParts);
  const iv = gcmIv(networkId, srcIp, nonce8);
  const [ct, tag] = encryptPayload(sessionKey, iv, padPayload(plaintext));
  const header = new PiaHeader6({ dstVar, srcVar, packetId, footerSize: tail.length, nonce8, tag, encrypted: true });
  return concat(header.pack(), ct, tail);
}

// Session Protocol 0x98. The station address is seven bytes: kind (0 for IPv4), IPv4, big-endian
// port.
export const SESSION_JOIN_REQUEST = 0;
export const STATION_ADDRESS_SIZE = 18;

// The protocols and versions a station at this band registers; a host compares the count and
// every version against its own first.
export const PROTO_NET = 0x2c;
export const PROTO_RTT = 0x58;
export const PROTO_UNRELIABLE = 0x68;
export const PROTO_CLONE = [0x74, 0x75, 0x76, 0x77] as const;
export const PROTO_RELIABLE = 0x7c;
export const PROTO_BROADCAST_RELIABLE = 0x80;
export const PROTO_SESSION = 0x98;
export const PROTO_MONITORING = 0xa4;
export const PROTO_STREAM_BROADCAST_RELIABLE = 0x81;
export const PROTO_CLONE_ATOMIC = 0x74;
export const PROTO_CLONE_CLOCK = 0x77;
export const BAND_PROTOCOLS: readonly (readonly [number, number])[] = [
  [PROTO_NET, 0],
  [PROTO_RTT, 3],
  [PROTO_UNRELIABLE, 1],
  [PROTO_CLONE_ATOMIC, 0],
  [PROTO_CLONE_CLOCK, 0],
  [PROTO_RELIABLE, 2],
  [PROTO_BROADCAST_RELIABLE, 3],
  [PROTO_STREAM_BROADCAST_RELIABLE, 3],
  [PROTO_SESSION, 0],
  [PROTO_MONITORING, 0],
];

/** A retail joiner's player id: 1 then 0 as two big-endian u64. */
export const DEFAULT_PLAYER_ID = concat(bigEndianU64(1n), new Uint8Array(8));

function bigEndianU64(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, false);
  return out;
}

/** The constant id, two zero bytes, the variable id. */
export function locationId(constantId: Uint8Array, variableId: number): Uint8Array {
  const cid = constantId.length === 6 ? concat(constantId, new Uint8Array(2)) : constantId;
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, variableId & 0xffff, false);
  return concat(cid, new Uint8Array(2), out);
}

export interface RetailJoinPlayer {
  id: Uint8Array;
  name: string | Uint8Array;
}

export interface BuildSessionJoinRetailOptions {
  srcPort?: number;
  protocols?: readonly (readonly [number, number])[];
  playerId?: Uint8Array;
  token?: Uint8Array;
  natMapping?: number;
  privateIpv6?: number;
  players?: readonly RetailJoinPlayer[];
  playerFlag?: number;
  nameKind?: number;
}

/**
 * A retail-layout 0x98 join request, as `pia6.py`'s own `build_session_join` — a different wire
 * layout from `connect.ts`'s `buildSessionJoin`/`buildSessionJoinV11` (same function name in the
 * Python source, three distinct layouts across the two files: this one uses real wire protocol
 * bytes via `BAND_PROTOCOLS`, `connect.ts`'s use an internal id scheme particular to that module).
 */
export function buildSessionJoinRetail(
  srcConstantId: Uint8Array,
  srcVar: number,
  srcIp: string | Uint8Array,
  dstConstantId: Uint8Array,
  dstVar: number,
  playerName: string,
  random4: Uint8Array,
  options: BuildSessionJoinRetailOptions = {},
): Uint8Array {
  const {
    srcPort = 12345,
    protocols = BAND_PROTOCOLS,
    playerId = DEFAULT_PLAYER_ID,
    token = new Uint8Array(32),
    natMapping = 0,
    privateIpv6 = 0,
    players,
    playerFlag = 1,
    nameKind = 1,
  } = options;
  const parts: Uint8Array[] = [new Uint8Array([SESSION_JOIN_REQUEST, protocols.length & 0xff])];
  for (const [pid, ver] of protocols) parts.push(new Uint8Array([pid & 0xff, ver & 0xff]));
  parts.push(padTo(random4.subarray(0, 4), 4));
  parts.push(locationId(srcConstantId, srcVar));
  parts.push(new Uint8Array([natMapping & 0xff, privateIpv6 & 0xff]));
  parts.push(padTo(token.subarray(0, 32), 32));
  parts.push(new Uint8Array([0]), ipBytes(srcIp), encodeBigEndian(srcPort, 2));
  parts.push(locationId(dstConstantId, dstVar));
  const effectivePlayers = players ?? [{ id: playerId, name: playerName }];
  parts.push(new Uint8Array([effectivePlayers.length & 0xff, playerFlag & 0xff]));
  for (const player of effectivePlayers) {
    const name = typeof player.name === 'string' ? new TextEncoder().encode(player.name) : player.name;
    parts.push(padTo(player.id.subarray(0, 16), 16));
    const sizeAndKind = new Uint8Array(5);
    new DataView(sizeAndKind.buffer).setUint32(0, name.length, false);
    sizeAndKind[4] = nameKind;
    parts.push(sizeAndKind, name);
  }
  return concat(...parts);
}
