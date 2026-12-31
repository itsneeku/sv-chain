/**
 * The Pia connection handshake (Net, Session, RTT) a joiner completes before the host admits it
 * (port of pokeldn's `ldn/pia_connect.py`).
 *
 * Variable ids are assigned per session and learned from the first packet: the header is
 * `[dst_var][src_var]`, the footer the destination var. A constant id is the 6-byte MAC plus 0000.
 *
 * This module's `PROTO_*` constants are an internal id scheme particular to it (1/3/10/13), not
 * the real wire protocol bytes `./pia6.ts` frames messages with (0x2C/0x58/0x7C/0x98) — ported
 * exactly as the Python has them. Nothing in the listed sources maps one scheme to the other;
 * whatever wires a `ConnectionManager` outbox entry onto the wire owns that mapping.
 */

import { concat } from './reliable.ts';

export const PROTO_NET = 1;
export const PROTO_RTT = 3;
export const PROTO_RELIABLE = 10;
export const PROTO_SESSION = 13;

// RTT and session control use header dst 0x0001, the session pseudo-station; the footer stays the
// host var.
export const SESSION_VAR = 0x0001;
export const RTT_ORIGINATE_PERIOD = 10;

export const NET_CONN_REQUEST = 0x11;
export const NET_CONN_RESPONSE = 0x12;
export const NET_UPDATE_PROPERTY = 0x50;
export const NET_UPDATE_PROPERTY_ACK = 0x51;
/** Repeated by a host destroying its network until its clients leave. */
export const NET_START_HOST_MIGRATION = 0x40;

export const SESSION_JOIN_REQUEST = 0;
export const SESSION_JOIN_RESPONSE = 2;
export const SESSION_UPDATE = 5;
export const SESSION_UPDATE_ACK = 6;
export const SESSION_START_HOST_MIGRATION = 7;

export const DEFAULT_PROTOCOLS: readonly (readonly [number, number])[] = [
  [1, 0],
  [3, 5],
  [5, 1],
  [10, 3],
  [13, 7],
  [15, 0],
];
export const DEFAULT_APP_VER = hex('0058');
// The Python literal `bytes.fromhex("00000000000000010000000000000000")` is 17 bytes, not the 16 a
// player id is everywhere else (pokeldn's own player id, `_build_player_info`'s length
// check). Ported as written, not silently fixed: flagged in the port report.
export const DEFAULT_PLAYER_ID = hex('00000000000000010000000000000000');

function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16);
  return out;
}

function ip4(ip: string): Uint8Array {
  return new Uint8Array(ip.split('.').map((x) => Number(x) & 0xff));
}

function u16be(v: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, v & 0xffff, false);
  return out;
}

function u32be(v: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, v >>> 0, false);
  return out;
}

function padTo(data: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  out.set(data.subarray(0, length));
  return out;
}

/**
 * `data[i]`, but throws like Python's `bytes.__getitem__` does past the end, instead of silently
 * returning `undefined`. Needed everywhere a parser relies on that exception to detect truncation
 * (`try`/`except (IndexError, ValueError)` in the Python) — plain indexing would otherwise let a
 * truncated packet silently produce wrong fields instead of being caught.
 */
function byteAt(data: Uint8Array, i: number): number {
  if (i < 0 || i >= data.length) throw new RangeError('index out of range');
  return data[i] as number;
}

function toHex(data: Uint8Array): string {
  return Array.from(data, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function parseNet(payload: Uint8Array): [number, number, Uint8Array] | null {
  if (payload.length < 4) return null;
  // `size` is not the body length: Net 0x11 stores the NetStation array size, 0x12 zero.
  return [payload[0] as number, payload[1] as number, payload.subarray(4)];
}

/** Echo the host's 0x11 seqid; a fixed value leaves the host resending 0x11 every 500 ms. */
export function buildNetResponse(seqid = 2): Uint8Array {
  return concat(new Uint8Array([0x01, NET_CONN_RESPONSE, 0x00, 0x00]), u32be(seqid));
}

export function ldnConstantId(mac: Uint8Array): Uint8Array {
  if (mac.length !== 6) throw new RangeError('LDN constant id requires a 6-byte MAC');
  return new Uint8Array([mac[2] as number, mac[4] as number, mac[5] as number, mac[3] as number, mac[1] as number, mac[0] as number, 0, 0]);
}

interface NetStationOptions {
  migrationState?: number;
  migrationRank?: number;
  prefixLen?: number;
}

/** A NetStation: prefix, 16-byte address (IPv4 first), big-endian port; empty is rank 0xff. */
function netStation(ip: string | null, port = 12345, options: NetStationOptions = {}): Uint8Array {
  const { migrationState = 0, migrationRank = 0, prefixLen = 4 } = options;
  const address = ip !== null ? concat(ip4(ip), new Uint8Array(12)) : new Uint8Array(16);
  const effectivePort = ip !== null ? port : 0;
  const prefix = concat(new Uint8Array([migrationState & 0xff, migrationRank & 0xff]), new Uint8Array(prefixLen - 2));
  return concat(prefix, address, u16be(effectivePort));
}

export interface BuildNetConnRequestOptions {
  maxStations?: number;
  stationSize?: number;
  migrating?: boolean;
}

/**
 * Net 0x11 carries all max_stations slots; the network id is the SSID CRC32 zero-extended to 8
 * bytes. `stationSize` is 22 at Pia 6.39 (the GBA app) and 21 at 6.16-6.23 (Legends Arceus).
 */
export function buildNetConnRequest(
  seqid: number,
  hostVar: number,
  hostMac: Uint8Array,
  networkId: number,
  stations: readonly string[],
  options: BuildNetConnRequestOptions = {},
): Uint8Array {
  const { maxStations = 6, stationSize = 22, migrating = false } = options;
  const entries = [...stations];
  if (entries.length < 1 || entries.length > maxStations) {
    throw new RangeError('Net 0x11 needs 1..max_stations occupied station addresses');
  }
  const prefixLen = stationSize - 18;
  const parts: Uint8Array[] = [u32be(seqid), u16be(hostVar), ldnConstantId(hostMac)];
  const networkId8 = new Uint8Array(8);
  new DataView(networkId8.buffer).setBigUint64(0, BigInt(networkId >>> 0), false);
  parts.push(networkId8, new Uint8Array([migrating ? 2 : 1]), u16be(maxStations), new Uint8Array([migrating ? 1 : 0]));
  entries.forEach((ip, rank) => parts.push(netStation(ip, 12345, { migrationRank: rank, prefixLen })));
  for (let i = 0; i < maxStations - entries.length; i++) parts.push(netStation(null, 12345, { migrationRank: 0xff, prefixLen }));
  const stationArraySize = maxStations * stationSize;
  const body = concat(...parts);
  return concat(new Uint8Array([0x01, NET_CONN_REQUEST]), u16be(stationArraySize), body);
}

/** The host retransmits its 0x50 every 500 ms until this ack echoes its seqid. */
export function buildNetPropertyAck(seqid: number): Uint8Array {
  return concat(new Uint8Array([0x01, NET_UPDATE_PROPERTY_ACK, 0x00, 0x00]), u32be(seqid));
}

/**
 * `[hostVar, hostMac, seqid]`. The host's constant id is the emulator's fixed virtual adapter MAC,
 * the same on every Switch, not its LDN MAC; the Session join must address it.
 */
export function parseNetConnRequest(payload: Uint8Array): [number, Uint8Array, number] | null {
  const n = parseNet(payload);
  if (!n || n[1] !== NET_CONN_REQUEST || n[2].length < 12) return null;
  const body = n[2];
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  return [view.getUint16(4, false), body.subarray(6, 12), view.getUint32(0, false)];
}

export interface ParsedRtt {
  type: number;
  version: number;
  systime: Uint8Array;
  subject: Uint8Array;
}

/**
 * Byte 0 type (0 request, 1 response), byte 3 protocol version, [8:16] system time, [19:21]
 * subject var id.
 */
export function parseRtt(payload: Uint8Array): ParsedRtt | null {
  if (payload.length < 16) return null;
  return {
    type: payload[0] as number,
    version: payload[3] as number,
    systime: payload.subarray(8, 16),
    subject: payload.length >= 21 ? payload.subarray(19, 21) : new Uint8Array(0),
  };
}

/** The request with byte 0 = 1; the host times its round trip off the echoed timestamp. */
export function buildRttResponse(request: Uint8Array): Uint8Array {
  const b = padTo(request.subarray(0, 21), 21);
  b[0] = 1;
  return b;
}

/** The host's last request as a template, type 0, a fresh system time. */
export function buildRttRequest(template: Uint8Array, systime: bigint): Uint8Array {
  const b = padTo(template.subarray(0, 21), 21);
  b[0] = 0;
  new DataView(b.buffer).setBigUint64(8, systime & 0xffffffffffffffffn, true);
  return b;
}

export interface BuildSessionJoinOptions {
  srcPort?: number;
  appVer?: Uint8Array;
  protocols?: readonly (readonly [number, number])[];
  playerId?: Uint8Array;
  token?: Uint8Array;
}

/** The GBA app's host accepts a zero `token`; a Legends Z-A joiner sends 0x06 then zeroes. */
export function buildSessionJoin(
  srcMac: Uint8Array,
  srcVar: Uint8Array,
  srcIp: string,
  dstMac: Uint8Array,
  dstVar: Uint8Array,
  playerName: string,
  random4: Uint8Array,
  options: BuildSessionJoinOptions = {},
): Uint8Array {
  const { srcPort = 12345, appVer = DEFAULT_APP_VER, protocols = DEFAULT_PROTOCOLS, playerId = DEFAULT_PLAYER_ID, token = new Uint8Array(32) } = options;
  const parts: Uint8Array[] = [new Uint8Array([SESSION_JOIN_REQUEST, protocols.length & 0xff])];
  for (const [pid, ver] of protocols) parts.push(new Uint8Array([pid, ver]));
  parts.push(appVer, random4, srcMac, new Uint8Array(2), srcVar, new Uint8Array(2), padTo(token, 32));
  parts.push(dstMac, new Uint8Array(2), dstVar, new Uint8Array([1, 1]));
  parts.push(new Uint8Array([0]), ip4(srcIp), u16be(srcPort));
  const nm = new TextEncoder().encode(playerName).subarray(0, 20);
  const len4 = new Uint8Array(4);
  new DataView(len4.buffer).setUint32(0, nm.length, false);
  parts.push(playerId, len4, new Uint8Array([1]), nm);
  return concat(...parts);
}

function constantId8(value: Uint8Array): Uint8Array {
  if (value.length === 6) return concat(value, new Uint8Array(2));
  if (value.length !== 8) throw new RangeError('Pia constant id must be 6 or 8 bytes');
  return value;
}

export interface PlayerInfo {
  playerId: Uint8Array;
  encoding: number;
  name: Uint8Array;
}

function parsePlayerInfo(payload: Uint8Array, offset: number): [PlayerInfo, number] {
  if (offset + 21 > payload.length) throw new RangeError('truncated Session PlayerInfo');
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const playerId = payload.subarray(offset, offset + 16);
  const nameSize = view.getUint32(offset + 16, false);
  const encoding = payload[offset + 20] as number;
  const end = offset + 21 + nameSize;
  if (nameSize > 40 || end > payload.length) throw new RangeError('invalid Session PlayerInfo name size');
  return [{ playerId, encoding, name: payload.subarray(offset + 21, end) }, end];
}

export interface ParsedSessionJoin {
  protocols: [number, number][];
  appVer: Uint8Array;
  random4: Uint8Array;
  sourceConstantId: Uint8Array;
  sourceVar: number;
  natMapping: number;
  privateIpv6: number;
  identificationToken: Uint8Array;
  destinationConstantId: Uint8Array;
  destinationVar: number;
  numPlayers: number;
  numParticipants: number;
  ip: string;
  port: number;
  players: PlayerInfo[];
}

/** None for a malformed or non-IPv4 request. */
export function parseSessionJoin(payload: Uint8Array): ParsedSessionJoin | null {
  try {
    if (payload.length < 2 || payload[0] !== SESSION_JOIN_REQUEST) return null;
    const nprotocols = payload[1] as number;
    let pos = 2;
    if (pos + nprotocols * 2 + 2 + 4 + 8 + 2 + 2 + 32 + 8 + 2 + 2 > payload.length) return null;
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const protocols: [number, number][] = [];
    for (let i = 0; i < nprotocols; i++) protocols.push([payload[pos + i * 2] as number, payload[pos + i * 2 + 1] as number]);
    pos += nprotocols * 2;
    const appVer = payload.subarray(pos, pos + 2);
    pos += 2;
    const random4 = payload.subarray(pos, pos + 4);
    pos += 4;
    const sourceConstantId = payload.subarray(pos, pos + 8);
    pos += 8;
    const sourceVar = view.getUint16(pos, false);
    pos += 2;
    const natMapping = payload[pos] as number;
    const privateIpv6 = payload[pos + 1] as number;
    pos += 2;
    const identificationToken = payload.subarray(pos, pos + 32);
    pos += 32;
    const destinationConstantId = payload.subarray(pos, pos + 8);
    pos += 8;
    const destinationVar = view.getUint16(pos, false);
    pos += 2;
    const numPlayers = payload[pos] as number;
    const numParticipants = payload[pos + 1] as number;
    pos += 2;
    if (pos >= payload.length || payload[pos] !== 0) return null;
    pos += 1;
    if (pos + 6 > payload.length) return null;
    const ip = Array.from(payload.subarray(pos, pos + 4)).join('.');
    pos += 4;
    const port = view.getUint16(pos, false);
    pos += 2;
    const players: PlayerInfo[] = [];
    for (let i = 0; i < numPlayers; i++) {
      const [player, next] = parsePlayerInfo(payload, pos);
      players.push(player);
      pos = next;
    }
    if (pos !== payload.length) return null;
    return {
      protocols,
      appVer,
      random4,
      sourceConstantId,
      sourceVar,
      natMapping,
      privateIpv6,
      identificationToken,
      destinationConstantId,
      destinationVar,
      numPlayers,
      numParticipants,
      ip,
      port,
      players,
    };
  } catch {
    return null;
  }
}

function buildPlayerInfo(playerId: Uint8Array, name: string | Uint8Array, encoding = 1): Uint8Array {
  if (playerId.length !== 16) throw new RangeError('Pia player id must be 16 bytes');
  const nameBytes = typeof name === 'string' ? new TextEncoder().encode(name) : name;
  if (nameBytes.length > 40) throw new RangeError('Pia player name is too long');
  const len4 = new Uint8Array(4);
  new DataView(len4.buffer).setUint32(0, nameBytes.length, false);
  return concat(playerId, len4, new Uint8Array([encoding]), nameBytes);
}

function buildSessionStation(
  constantId: Uint8Array,
  variableId: number,
  ip: string,
  port: number,
  stationIndex: number,
  joinOrder: number,
  token: Uint8Array,
  numPlayers: number,
  numParticipants: number,
  players: readonly { playerId: Uint8Array; name: string | Uint8Array; encoding?: number }[],
): Uint8Array {
  if (token.length !== 32) throw new RangeError('Pia identification token must be 32 bytes');
  const parts: Uint8Array[] = [
    constantId8(constantId),
    u16be(variableId),
    ip4(ip),
    u16be(port),
    new Uint8Array([stationIndex & 0xff]),
    u16be(joinOrder),
    new Uint8Array(2),
    token,
    new Uint8Array([numPlayers & 0xff, numParticipants & 0xff]),
    new Uint8Array(2),
  ];
  for (const player of players) parts.push(buildPlayerInfo(player.playerId, player.name, player.encoding ?? 1));
  return concat(...parts);
}

export interface BuildSessionUpdateOptions {
  hostPlayerId?: Uint8Array;
  sequenceId?: number;
  hostToken?: Uint8Array;
  updateSequence?: number;
}

/** The leader's Session type-5 update, Pia 6.39: a one-fragment 7-byte header, leader first. */
export function buildSessionUpdate(
  join: ParsedSessionJoin,
  hostConstantId: Uint8Array,
  hostVar: number,
  hostIp: string,
  hostName: string,
  options: BuildSessionUpdateOptions = {},
): Uint8Array {
  const { hostPlayerId = DEFAULT_PLAYER_ID, sequenceId = 1, hostToken = new Uint8Array(32), updateSequence = 0 } = options;
  if (!join || !join.players.length) throw new RangeError('a parsed Session join with at least one player is required');
  const hostStation = buildSessionStation(hostConstantId, hostVar, hostIp, 12345, 0, 0, padTo(hostToken, 32), 1, 1, [
    { playerId: hostPlayerId, name: hostName, encoding: 1 },
  ]);
  const guestStation = buildSessionStation(
    join.sourceConstantId,
    join.sourceVar,
    join.ip,
    join.port,
    1,
    1,
    join.identificationToken,
    join.numPlayers,
    join.numParticipants,
    join.players.map((p) => ({ playerId: p.playerId, name: p.name, encoding: p.encoding })),
  );
  // [type, sequence:u16, fragment count, fragment index, offset:u16].
  const out = new Uint8Array(7);
  out[0] = 5;
  new DataView(out.buffer).setUint16(1, updateSequence & 0xffff, false);
  out[3] = 1;
  out[4] = 0;
  new DataView(out.buffer).setUint16(5, 3, false);
  return concat(
    out,
    constantId8(hostConstantId),
    u16be(hostVar),
    new Uint8Array([2, 0]),
    u16be(sequenceId),
    u16be(updateSequence),
    new Uint8Array(4),
    hostStation,
    guestStation,
  );
}

export function buildSessionJoinResponse(join: ParsedSessionJoin, hostConstantId: Uint8Array, hostVar: number, random4: Uint8Array): Uint8Array {
  if (random4.length !== 4) throw new RangeError('Session join response random value must be four bytes');
  const versions = new Map(join.protocols);
  const sessionVersion = versions.get(PROTO_SESSION) ?? 7;
  return concat(
    new Uint8Array([SESSION_JOIN_RESPONSE, PROTO_SESSION, sessionVersion, 1]),
    new Uint8Array(4),
    random4,
    constantId8(hostConstantId),
    u16be(hostVar),
    constantId8(join.sourceConstantId),
    u16be(join.sourceVar),
    new Uint8Array([1]),
    u16be(1),
    new Uint8Array(2),
  );
}

export const SESSION_LEAVE_REQUEST = 3;
export const SESSION_LEAVE_RESPONSE = 4;

/**
 * The host's Session type-4 answer to a 6.39 type-3 leave request, 15 bytes: type, random, the
 * request's constant id and variable id.
 */
export function buildSessionLeaveResponse(request: Uint8Array, random4: Uint8Array): Uint8Array {
  if ((request.length !== 0x16 && request.length !== 0x22) || request[0] !== SESSION_LEAVE_REQUEST) {
    throw new RangeError('not a 6.39 Session leave request');
  }
  if (random4.length !== 4) throw new RangeError('Session leave response random value must be four bytes');
  return concat(new Uint8Array([4]), random4, request.subarray(5, 15));
}

// Pia 6.16-6.30 (version 11) Session layouts.
export const SESSION_JOIN_ACK = 1;
export const WIRE_SESSION_PROTOCOL = 0x98;

function locationId(constantId: Uint8Array, variableId: number): Uint8Array {
  return concat(constantId8(constantId), new Uint8Array(2), u16be(variableId));
}

export interface ParsedSessionJoinV11 {
  protocols: [number, number][];
  app4: Uint8Array;
  sourceConstantId: Uint8Array;
  sourceVar: number;
  identificationToken: Uint8Array;
  ip: string;
  port: number;
  destinationConstantId: Uint8Array;
  destinationVar: number;
  numPlayers: number;
  numParticipants: number;
  players: PlayerInfo[];
}

/** A version-11 Session type-0 join request (`0x7364e4`), or null when malformed. */
export function parseSessionJoinV11(payload: Uint8Array, headerEnd?: number): ParsedSessionJoinV11 | null {
  try {
    if (payload.length < 2 || payload[0] !== SESSION_JOIN_REQUEST) return null;
    const nprotocols = payload[1] as number;
    let p = 2 + nprotocols * 2;
    const protocols: [number, number][] = [];
    for (let i = 0; i < nprotocols; i++) protocols.push([byteAt(payload, 2 + i * 2), byteAt(payload, 2 + i * 2 + 1)]);
    if (headerEnd !== undefined) p = headerEnd;
    if (p + 4 + 12 + 32 + 3 + 6 + 12 + 2 > payload.length) return null;
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const app4 = payload.subarray(p, p + 4);
    const sourceConstantId = payload.subarray(p + 4, p + 12);
    const sourceVar = view.getUint16(p + 14, false);
    const identificationToken = payload.subarray(p + 16, p + 48);
    const ip = Array.from(payload.subarray(p + 51, p + 55)).join('.');
    const port = view.getUint16(p + 55, false);
    const destinationConstantId = payload.subarray(p + 57, p + 65);
    const destinationVar = view.getUint16(p + 67, false);
    const numPlayers = payload[p + 69] as number;
    const numParticipants = payload[p + 70] as number;
    const players: PlayerInfo[] = [];
    let q = p + 71;
    for (let i = 0; i < numPlayers; i++) {
      const [player, next] = parsePlayerInfo(payload, q);
      players.push(player);
      q = next;
    }
    return {
      protocols,
      app4,
      sourceConstantId,
      sourceVar,
      identificationToken,
      ip,
      port,
      destinationConstantId,
      destinationVar,
      numPlayers,
      numParticipants,
      players,
    };
  } catch {
    return null;
  }
}

/** Session type-1 join ack, 25 bytes (`0x737534`). */
export function buildSessionJoinAckV11(hostConstantId: Uint8Array, hostVar: number, consoleConstantId: Uint8Array, consoleVar: number): Uint8Array {
  return concat(new Uint8Array([SESSION_JOIN_ACK]), locationId(hostConstantId, hostVar), locationId(consoleConstantId, consoleVar));
}

export interface BuildSessionJoinResponseV11Options {
  version?: number;
  status?: number;
  route?: readonly [number, number] | null;
  stationIndex?: number;
  joinOrder?: number;
  sequenceId?: number;
  random4?: Uint8Array;
}

/**
 * Session type-2 join response (`0x7379c0`). `route: null` gives the 41-byte form a Scarlet host
 * sends; with a route it is Arceus's 43 bytes.
 */
export function buildSessionJoinResponseV11(
  hostConstantId: Uint8Array,
  hostVar: number,
  consoleConstantId: Uint8Array,
  consoleVar: number,
  options: BuildSessionJoinResponseV11Options = {},
): Uint8Array {
  const { version = 0, status = 1, route = [0, 1], stationIndex = 1, joinOrder = 1, sequenceId = 1, random4 = new Uint8Array(4) } = options;
  if (random4.length !== 4) throw new RangeError('Session join response random value must be four bytes');
  const assignment = route === null ? new Uint8Array(0) : new Uint8Array([route[0] & 0xff, route[1] & 0xff]);
  return concat(
    new Uint8Array([SESSION_JOIN_RESPONSE, WIRE_SESSION_PROTOCOL, version & 0xff, status & 0xff]),
    new Uint8Array(4),
    random4,
    locationId(hostConstantId, hostVar),
    locationId(consoleConstantId, consoleVar),
    assignment,
    new Uint8Array([stationIndex & 0xff]),
    u16be(joinOrder),
    u16be(sequenceId),
  );
}

export interface SessionStationV11 {
  constantId: Uint8Array;
  variableId: number;
  ip: string;
  port: number;
  stationIndex: number;
  route?: readonly [number, number] | null;
  joinOrder?: number;
  token?: Uint8Array;
  players?: readonly { playerId: Uint8Array; name: string | Uint8Array; encoding?: number }[];
  participants?: number;
  nat?: number;
  privateIpv6?: boolean;
}

/**
 * One IPv4 station of a version-11 type-5 list (`0x739050`). `route: null` gives Scarlet's 79-byte
 * station, with a route Arceus's 81. The caller clears its IPv6 bitmap bit. `route`, `joinOrder`,
 * `token` and `players` default the way `build_session_update_v11`'s own `st.get(key, default)`
 * calls do — this helper has no other caller to diverge from that.
 */
function sessionStationV11(station: SessionStationV11): Uint8Array {
  const {
    constantId,
    variableId,
    ip,
    port,
    stationIndex,
    route = [0, 0],
    joinOrder = 0,
    token = new Uint8Array(32),
    players = [],
    participants,
    nat = 0,
    privateIpv6 = false,
  } = station;
  if (token.length !== 32) throw new RangeError('Pia identification token must be 32 bytes');
  const varField = new Uint8Array(4);
  new DataView(varField.buffer).setUint16(2, variableId & 0xffff, false);
  const parts: Uint8Array[] = [constantId8(constantId), varField, ip4(ip), u16be(port)];
  if (route !== null) parts.push(new Uint8Array([route[0] & 0xff, route[1] & 0xff]));
  parts.push(new Uint8Array([stationIndex & 0xff]), u16be(joinOrder), new Uint8Array([nat & 0xff, privateIpv6 ? 1 : 0]), token);
  parts.push(new Uint8Array([players.length & 0xff, (participants ?? players.length) & 0xff]));
  for (const player of players) parts.push(buildPlayerInfo(player.playerId, player.name, player.encoding ?? 1));
  return concat(...parts);
}

/** Session type-3 leave request, 24 bytes. Nothing reads the random word back. */
export function buildSessionLeaveV11(constantId: Uint8Array, variableId: number, ip: string, port = 12345, addressKind = 0, random4: Uint8Array = new Uint8Array(4)): Uint8Array {
  return concat(new Uint8Array([SESSION_LEAVE_REQUEST]), padTo(random4, 4), locationId(constantId, variableId), new Uint8Array([addressKind & 0xff]), ip4(ip), u16be(port));
}

/**
 * The host's type-4 answer to a type-3 leave request: the request's location id echoed, 17 bytes.
 */
export function buildSessionLeaveResponseV11(request: Uint8Array, random4: Uint8Array): Uint8Array {
  if (request.length < 17 || request[0] !== SESSION_LEAVE_REQUEST) throw new RangeError('not a leave request');
  return concat(new Uint8Array([SESSION_LEAVE_RESPONSE]), padTo(random4, 4), request.subarray(5, 17));
}

/**
 * Session type-5 station-list update, 6.16-6.30 band, one fragment at offset 3 (`0x738740`).
 */
export function buildSessionUpdateV11(hostConstantId: Uint8Array, hostVar: number, stations: readonly SessionStationV11[], sequenceId = 1): Uint8Array {
  const count = stations.length;
  const payload: Uint8Array[] = [constantId8(hostConstantId)];
  const varField = new Uint8Array(4);
  new DataView(varField.buffer).setUint16(2, hostVar & 0xffff, false);
  payload.push(varField, new Uint8Array([count & 0xff]), new Uint8Array(Math.floor((count + 31) / 32) * 4));
  for (const st of stations) payload.push(sessionStationV11(st));
  const fragmentHeader = concat(new Uint8Array([SESSION_UPDATE]), u16be(sequenceId), new Uint8Array([1, 0]), u16be(3));
  return concat(fragmentHeader, ...payload);
}

export const JOIN_RESPONSE_STATUS: Record<number, string> = {
  1: 'accepted',
  3: 'protocol version mismatch',
  4: 'denied by the host',
  5: 'session not accepting',
};

export interface ParsedSessionJoinResponseV11 {
  protocol: number;
  version: number;
  status: number;
  statusName: string;
  value: number;
  random: Uint8Array;
  hostConstantId: Uint8Array;
  hostVar: number;
  consoleConstantId: Uint8Array;
  consoleVar: number;
  route: readonly [number, number] | null;
  stationIndex: number;
  joinOrder: number;
  sequenceId: number;
}

/** Session type 2 as the host writes it. On status 3, +1 and +2 name the offending protocol. */
export function parseSessionJoinResponseV11(payload: Uint8Array): ParsedSessionJoinResponseV11 | null {
  if (payload.length < 41 || payload[0] !== SESSION_JOIN_RESPONSE) return null;
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const routed = payload.length >= 43;
  const p = routed ? 38 : 36;
  const status = payload[3] as number;
  return {
    protocol: payload[1] as number,
    version: payload[2] as number,
    status,
    statusName: JOIN_RESPONSE_STATUS[status] ?? '?',
    value: view.getUint32(4, false),
    random: payload.subarray(8, 12),
    hostConstantId: payload.subarray(12, 20),
    hostVar: view.getUint16(22, false),
    consoleConstantId: payload.subarray(24, 32),
    consoleVar: view.getUint16(34, false),
    route: routed ? [payload[36] as number, payload[37] as number] : null,
    stationIndex: payload[p] as number,
    joinOrder: view.getUint16(p + 1, false),
    sequenceId: view.getUint16(p + 3, false),
  };
}

export interface ParsedSessionUpdateStation {
  constantId: Uint8Array;
  variableId: number;
  ip: string;
  port: number;
  route: readonly [number, number] | null;
  stationIndex: number;
  joinOrder: number;
  nat: number;
  privateIpv6: number;
  token: Uint8Array;
  participants: number;
  players: PlayerInfo[];
}

export interface ParsedSessionUpdate {
  sequenceId: number;
  fragmentCount: number;
  fragmentIndex: number;
  offset: number;
  stations: ParsedSessionUpdateStation[];
  hostConstantId?: Uint8Array;
  hostVar?: number;
  truncated?: boolean;
}

/**
 * The reverse of `buildSessionUpdateV11`; a partial fragment returns its header only. Scarlet's
 * entries carry no route bytes (`routeBytes: 0`).
 */
export function parseSessionUpdateV11(payload: Uint8Array, routeBytes = 2): ParsedSessionUpdate | null {
  if (payload.length < 7 || payload[0] !== SESSION_UPDATE) return null;
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const out: ParsedSessionUpdate = {
    sequenceId: view.getUint16(1, false),
    fragmentCount: payload[3] as number,
    fragmentIndex: payload[4] as number,
    offset: view.getUint16(5, false),
    stations: [],
  };
  if (out.fragmentCount !== 1 || out.offset !== 3) return out;
  const body = payload.subarray(7);
  const bodyView = new DataView(body.buffer, body.byteOffset, body.byteLength);
  try {
    out.hostConstantId = body.subarray(0, 8);
    out.hostVar = bodyView.getUint16(10, false);
    const count = byteAt(body, 12);
    const bitmap = body.subarray(13, 13 + Math.floor((count + 31) / 32) * 4);
    let p = 13 + bitmap.length;
    for (let i = 0; i < count; i++) {
      const word = bitmap.length > (Math.floor(i / 32) * 4 + 3) ? new DataView(bitmap.buffer, bitmap.byteOffset + Math.floor(i / 32) * 4, 4).getUint32(0, true) : 0;
      const ipv6 = ((word >>> (i % 32)) & 1) !== 0;
      const constantId = body.subarray(p, p + 8);
      const variableId = bodyView.getUint16(p + 10, false);
      p += 12;
      let ip: string;
      let port: number;
      if (ipv6) {
        ip = toHex(body.subarray(p, p + 16));
        port = bodyView.getUint16(p + 16, false);
        p += 18;
      } else {
        ip = Array.from(body.subarray(p, p + 4)).join('.');
        port = bodyView.getUint16(p + 4, false);
        p += 6;
      }
      const route: readonly [number, number] | null = routeBytes === 2 ? [byteAt(body, p), byteAt(body, p + 1)] : null;
      p += routeBytes;
      const stationIndex = byteAt(body, p);
      const joinOrder = bodyView.getUint16(p + 1, false);
      const nat = byteAt(body, p + 3);
      const privateIpv6 = byteAt(body, p + 4);
      const token = body.subarray(p + 5, p + 37);
      const nplayers = byteAt(body, p + 37);
      const participants = byteAt(body, p + 38);
      p += 39;
      const players: PlayerInfo[] = [];
      for (let j = 0; j < nplayers; j++) {
        const [player, next] = parsePlayerInfo(body, p);
        players.push(player);
        p = next;
      }
      out.stations.push({ constantId, variableId, ip, port, route, stationIndex, joinOrder, nat, privateIpv6, token, participants, players });
    }
  } catch {
    out.truncated = true;
  }
  return out;
}

export const SESSION_START_HOST_MIGRATION_ACK = 8;

export interface ParsedSessionMigrationV11 {
  hostConstantId: Uint8Array;
  hostVar: number;
  hostIp: string;
  hostPort: number;
  targetConstantId: Uint8Array;
  targetVar: number;
}

/** Session type 7 (`LeaveMeshWithHostMigrationJob`), the host naming its successor. */
export function parseSessionMigrationV11(payload: Uint8Array): ParsedSessionMigrationV11 | null {
  if (payload.length < 32 || payload[0] !== SESSION_START_HOST_MIGRATION) return null;
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  return {
    hostConstantId: payload.subarray(1, 9),
    hostVar: view.getUint16(11, false),
    hostIp: Array.from(payload.subarray(14, 18)).join('.'),
    hostPort: view.getUint16(18, false),
    targetConstantId: payload.subarray(20, 28),
    targetVar: view.getUint16(30, false),
  };
}

/** Session type 7, as `parseSessionMigrationV11` reads it. */
export function buildSessionMigrationV11(hostConstantId: Uint8Array, hostVar: number, hostIp: string, targetConstantId: Uint8Array, targetVar: number, port = 12345, tail = 1): Uint8Array {
  return concat(
    new Uint8Array([SESSION_START_HOST_MIGRATION]),
    locationId(hostConstantId, hostVar),
    new Uint8Array(1),
    ip4(hostIp),
    u16be(port),
    locationId(targetConstantId, targetVar),
    u16be(tail),
  );
}

/** Session type 8, 25 bytes: the self location id, then the host's. */
export function buildSessionMigrationAckV11(selfConstantId: Uint8Array, selfVar: number, hostConstantId: Uint8Array, hostVar: number): Uint8Array {
  return concat(new Uint8Array([SESSION_START_HOST_MIGRATION_ACK]), locationId(selfConstantId, selfVar), locationId(hostConstantId, hostVar));
}

/** Session type 6, 13 bytes: type, own constant id, 00 00, the sequence applied. */
export function buildSessionUpdateAckV11(consoleConstantId: Uint8Array, sequenceId: number): Uint8Array {
  return concat(new Uint8Array([SESSION_UPDATE_ACK]), constantId8(consoleConstantId), new Uint8Array(2), u16be(sequenceId));
}

export function parseSession(payload: Uint8Array): { type: number; count?: number } | null {
  if (!payload.length) return null;
  const t = payload[0] as number;
  const rec: { type: number; count?: number } = { type: t };
  if ((t === SESSION_JOIN_REQUEST || t === SESSION_UPDATE) && payload.length > 2) rec.count = payload[1] as number;
  return rec;
}

// A stage advances only on the host's retransmitted message, so a lost send is repeated.
export const ST_NET = 'net';
export const ST_FINALIZE = 'finalize';
export const ST_CONNECTED = 'connected';
export const NET_WAIT = ST_NET;
export const SESSION_WAIT = ST_FINALIZE;
export const CONNECTED = ST_CONNECTED;
export type ConnectionState = typeof ST_NET | typeof ST_FINALIZE | typeof ST_CONNECTED;

/** Session type 6 `06 <our_mac:6> 0000 0000000000 01`, carrying the joiner's own constant id. */
export function buildSessionFinalize(ourMac: Uint8Array): Uint8Array {
  return concat(new Uint8Array([6]), ourMac, new Uint8Array(2), new Uint8Array(5), new Uint8Array([1]));
}

function vid(x: number | Uint8Array): number {
  if (typeof x === 'number') return x;
  let v = 0;
  for (const b of x) v = v * 256 + b;
  return v;
}

export interface OutboxEntry {
  proto: number;
  payload: Uint8Array;
  dst: number;
  src: number;
  compress: boolean;
  footer: boolean;
  establishing: boolean;
  unicast: true;
  pktid: number | null;
  footerVar: number | null;
}

export interface ConnectionManagerOptions {
  ourVar?: number | Uint8Array;
  playerName?: string;
  random4?: Uint8Array;
  log?: (message: string) => void;
  info?: (message: string) => void;
  playerId?: Uint8Array;
  rttBeforeFinalize?: boolean;
  joinRepeatTicks?: number;
}

/** The connection-state machine a joiner drives to completion. */
export class ConnectionManager {
  playerId: Uint8Array;
  rttBeforeFinalize: boolean;
  joinRepeatTicks: number;
  private joinSentTick: number | null = null;
  ourMac: Uint8Array;
  hostMac: Uint8Array;
  ourIp: string;
  hostIp: string;
  ourVar: number;
  hostVar: number | null = null;
  playerName: string;
  random4: Uint8Array;
  log: (message: string) => void;
  info: (message: string) => void;
  state: ConnectionState = ST_NET;
  private outbox: OutboxEntry[] = [];
  private lastHostRtt: Uint8Array | null = null;
  private rttSystime = 0x10000n;
  private rttOrigTick = -1e9;
  private readonly rttPending = new Map<bigint, number>();
  readonly rttSamples: number[] = [];

  constructor(ourMac: Uint8Array, hostMac: Uint8Array, ourIp: string, hostIp: string, options: ConnectionManagerOptions = {}) {
    const { ourVar = 0xc493, playerName = 'sv-chain', random4 = new Uint8Array(4), log = () => {}, info, playerId, rttBeforeFinalize = false, joinRepeatTicks = 0 } = options;
    this.playerId = playerId ?? DEFAULT_PLAYER_ID;
    this.rttBeforeFinalize = rttBeforeFinalize;
    this.joinRepeatTicks = joinRepeatTicks;
    this.ourMac = ourMac;
    this.hostMac = hostMac;
    this.ourIp = ourIp;
    this.hostIp = hostIp;
    this.ourVar = vid(ourVar);
    this.playerName = playerName;
    this.random4 = random4;
    this.log = log;
    this.info = info ?? log;
  }

  /**
   * A type-0 RTT probe every RTT_ORIGINATE_PERIOD VBlanks once connected; the host expects them.
   * Waits for a host request to copy the layout from.
   */
  maybeOriginateRtt(tick: number): void {
    if (!this.connected || this.lastHostRtt === null || this.hostVar === null) return;
    if (tick - this.rttOrigTick < RTT_ORIGINATE_PERIOD) return;
    this.rttOrigTick = tick;
    this.rttSystime = (this.rttSystime + 1n) & 0xffffffffffffffffn;
    this.rttPending.set(this.rttSystime, tick);
    if (this.rttPending.size > 64) {
      const oldest = [...this.rttPending.entries()].sort((a, b) => a[1] - b[1]).slice(0, 32);
      for (const [k] of oldest) this.rttPending.delete(k);
    }
    this.q(PROTO_RTT, buildRttRequest(this.lastHostRtt, this.rttSystime), SESSION_VAR, this.ourVar, false, true, false, { footerVar: this.hostVar });
  }

  get connected(): boolean {
    return this.state === ST_CONNECTED;
  }

  learnIds(ourVar: number | Uint8Array | null, hostVar: number | Uint8Array | null): void {
    if (ourVar !== null) this.ourVar = vid(ourVar);
    if (hostVar !== null) this.hostVar = vid(hostVar);
  }

  private join(): Uint8Array {
    return buildSessionJoin(this.ourMac, u16be(this.ourVar), this.ourIp, this.hostMac, u16be(this.hostVar ?? 0), this.playerName, this.random4, {
      playerId: this.playerId,
    });
  }

  maybeRepeatJoin(tick: number): void {
    if (!this.joinRepeatTicks || this.state !== ST_NET || this.hostVar === null || this.joinSentTick === null) return;
    if (tick - this.joinSentTick < this.joinRepeatTicks) return;
    this.joinSentTick = tick;
    this.q(PROTO_SESSION, this.join(), 0, this.ourVar, true, false, true, { pktid: 0 });
    this.log('[pia] re-sent the Session join (join_repeat_ticks)');
  }

  /** Establishing frames force `pktid` 0; RTT sets `footerVar` to the host var. */
  private q(
    proto: number,
    payload: Uint8Array,
    dst: number,
    src: number,
    compress: boolean,
    footer: boolean,
    establishing: boolean,
    options: { pktid?: number | null; footerVar?: number | null } = {},
  ): void {
    this.outbox.push({
      proto,
      payload,
      dst,
      src,
      compress,
      footer,
      establishing,
      unicast: true,
      pktid: options.pktid ?? null,
      footerVar: options.footerVar ?? null,
    });
  }

  onMessage(proto: number, payload: Uint8Array, tick: number | null = null): void {
    if (proto === PROTO_NET) {
      const n = parseNet(payload);
      if (n && n[1] === NET_CONN_REQUEST && this.state === ST_NET) {
        const req = parseNetConnRequest(payload);
        let seqid = 2;
        if (req) {
          const [hostVar, hostMac, reqSeqid] = req;
          this.hostMac = hostMac;
          if (this.hostVar === null) this.hostVar = hostVar;
          seqid = reqSeqid;
        }
        this.q(PROTO_NET, buildNetResponse(seqid), 0, 0, false, false, true, { pktid: 0 });
        if (this.hostVar !== null) {
          this.q(PROTO_SESSION, this.join(), 0, this.ourVar, true, false, true, { pktid: 0 });
          if (this.joinSentTick === null && tick !== null) this.joinSentTick = tick;
        }
      } else if (n && n[1] === NET_UPDATE_PROPERTY) {
        const body = n[2];
        const seqid = body.length >= 4 ? new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(0, false) : 1;
        this.q(PROTO_NET, buildNetPropertyAck(seqid), 0, this.ourVar, false, false, true);
      }
    } else if (proto === PROTO_SESSION) {
      // Finalize on the type-5 accept only: native sends exactly one.
      const s = parseSession(payload);
      if (s && s.type === SESSION_UPDATE && this.hostVar !== null && this.state !== ST_CONNECTED) {
        this.q(PROTO_SESSION, buildSessionFinalize(this.ourMac), this.hostVar, this.ourVar, false, true, false);
      }
      if (this.state === ST_NET) {
        this.state = ST_FINALIZE;
        this.log('host acked join (Session) -> FINALIZE');
        this.info('Host acknowledged our join.');
      }
    } else if (proto === PROTO_RTT || proto === PROTO_RELIABLE) {
      if (this.state === ST_FINALIZE) {
        this.state = ST_CONNECTED;
        this.log('host live (RTT/Reliable) -> CONNECTED');
        this.info('Connection established.');
      }
      // Native does not answer RTT before finalize.
      if (proto === PROTO_RTT && (this.state !== ST_NET || this.rttBeforeFinalize) && this.hostVar !== null) {
        const r = parseRtt(payload);
        if (r && r.type === 0) {
          this.lastHostRtt = payload.subarray(0, 21);
          this.q(PROTO_RTT, buildRttResponse(payload), SESSION_VAR, this.ourVar, false, true, false, { footerVar: this.hostVar });
        } else if (r && r.type === 1 && tick !== null) {
          const systime = new DataView(r.systime.buffer, r.systime.byteOffset, r.systime.byteLength).getBigUint64(0, true);
          const sent = this.rttPending.get(systime);
          this.rttPending.delete(systime);
          if (sent !== undefined && tick >= sent) this.rttSamples.push(tick - sent);
        }
      }
    }
  }

  drain(): OutboxEntry[] {
    const out = this.outbox;
    this.outbox = [];
    return out;
  }
}
