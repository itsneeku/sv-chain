// Everything a Scarlet / Violet local session is keyed on, ported from pokeldn's
// `sv/session.py` and `ldn/beacon.py`; pokeldn's SV notes have the address or scan
// behind each value.

// 64 bytes used raw, data 0x44dfd0a of main 4.0.0; equal to Sword's and Arceus's.
export const PASSPHRASE = new TextEncoder().encode(
  'W3GoSMEn7RIIUQ89rzqBHGhGferRNb7K18ZBq2aNuj8Us9RO9Q9JYyGOZlLy8MYL',
);

// Sixteen ASCII bytes at data 0x44dfcfe.
export const GAME_KEY = new TextEncoder().encode('p1frXqxmeCZWFv0X');

// Both retail versions advertise Scarlet's id (pokeldn's SV notes).
export const COMM_ID_SCARLET = 0x0100a3d008c5c000n;
export const COMM_ID_VIOLET = 0x01008f6008c5e000n;

// A searching retail Scarlet 4.0.0, offline, no link code.
export const LDN_PROTOCOL = 1; // AES-CTR
export const ADVERTISE_VERSION = 4;
export const SCENE_ID = 4;
export const APP_VERSION = 21; // the LDN application version field
export const MAX_PARTICIPANTS = 2;
export const SYS_COMM_VERSION = 0x15; // the Pia system block's system communication version
export const APP_COMM_VERSION = 0x15; // and its application communication version
export const ADVERTISE_NAME = ' '; // the console does not publish its own name
export const GAME_DATA_SIZE = 40; // the game's bytes after the 0x5c system block: zero on every scan
// Both retail consoles (Switch 2) advertise platform 1; the LDN layer's default is 0.
export const PLATFORM = 1;

// Link Code: masked into the user password and in clear at game byte +0x00, length at +0x24
// (pokeldn's SV notes, The link code).
export const LINK_CODE_MASK = hex('e5ab19ed742b6d40885998bf968aa166');
export const CODE_LEN_OFF = 0x24;

function hex(text: string): Uint8Array {
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** The sixteen password bytes a console searching with this code advertises. */
export function userPassword(code: string): Uint8Array {
  const codeBytes = padTo(new TextEncoder().encode(code), 16);
  return Uint8Array.from(LINK_CODE_MASK, (m, i) => m ^ codeBytes[i]!);
}

function padTo(data: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  out.set(data.slice(0, length), 0);
  return out;
}

/** The 40 game bytes for a code: the code, zeros, its length as a u32 at +0x24. */
export function buildGameData(code: string): Uint8Array {
  const raw = new TextEncoder().encode(code);
  if (raw.length > 16) throw new Error(`a link code is at most 16 bytes, not ${raw.length}`);
  const out = new Uint8Array(GAME_DATA_SIZE);
  out.set(raw, 0);
  new DataView(out.buffer).setUint32(CODE_LEN_OFF, raw.length, true);
  return out;
}

/** The code a network advertises, or "" when it carries none. */
export function linkCode(appData: Uint8Array): string {
  const game = appData.slice(0x5c, 0x5c + GAME_DATA_SIZE);
  if (game.length < GAME_DATA_SIZE) return '';
  const size = new DataView(game.buffer, game.byteOffset).getUint32(CODE_LEN_OFF, true);
  return new TextDecoder('ascii', { fatal: false }).decode(game.slice(0, Math.min(size, 16)));
}

// --- Pia system advertisement header, ported from pokeldn's `ldn/beacon.py` ---

export const PIA_HDR = 0x5c;
export const PIA_NAME_UTF8 = 1;
export const PIA_NAME_UTF16 = 2;

export interface BuildPiaHeaderOptions {
  sysCommVer?: number;
  appCommVer?: number;
  userPassword?: Uint8Array;
  playerLimitEnabled?: boolean;
  numPlayers?: number;
  nickname?: string;
  nameEncoding?: number;
}

function encodePiaName(nickname: string, encoding: number): Uint8Array {
  if (encoding === PIA_NAME_UTF16) {
    const out = new Uint8Array(nickname.length * 2);
    const view = new DataView(out.buffer);
    for (let i = 0; i < nickname.length; i++) view.setUint16(i * 2, nickname.charCodeAt(i), false);
    return out;
  }
  return new TextEncoder().encode(nickname);
}

/** 92-byte big-endian Pia system header; the game's application data follows at 0x5C. */
export function buildPiaHeader(options: BuildPiaHeaderOptions = {}): Uint8Array {
  const sysCommVer = options.sysCommVer ?? SYS_COMM_VERSION;
  const appCommVer = options.appCommVer ?? APP_COMM_VERSION;
  const password = options.userPassword ?? new Uint8Array(0);
  const playerLimitEnabled = options.playerLimitEnabled ?? true;
  const numPlayers = options.numPlayers ?? 1;
  const nameEncoding = options.nameEncoding ?? PIA_NAME_UTF8;
  const name = encodePiaName(options.nickname ?? 'sv-chain', nameEncoding).slice(0, 64);

  const h = new Uint8Array(PIA_HDR);
  const view = new DataView(h.buffer);
  view.setUint16(0x00, PIA_HDR, false);
  h[0x02] = sysCommVer & 0xff;
  view.setUint16(0x03, appCommVer & 0xffff, false);
  h.set(padTo(password.slice(0, 16), 16), 0x05);
  h[0x15] = playerLimitEnabled ? 1 : 0;
  h[0x16] = numPlayers & 0xff;
  view.setUint32(0x17, name.length, false);
  h[0x1b] = nameEncoding & 0xff;
  h.set(name, 0x1c);
  return h;
}

export interface DecodedPiaHeader {
  size: number;
  sysCommVer: number;
  appCommVer: number;
  userPassword: Uint8Array;
  playerLimitEnabled: number;
  numPlayers: number;
  nameSize: number;
  nameEncoding: number;
  nickname: string;
}

export function decodePiaHeader(header: Uint8Array): DecodedPiaHeader {
  const h = padTo(header.slice(0, PIA_HDR), PIA_HDR);
  const view = new DataView(h.buffer, h.byteOffset);
  const nameSize = view.getUint32(0x17, false);
  const enc = h[0x1b]!;
  const rawName = h.slice(0x1c, 0x1c + Math.min(nameSize, 64));
  const nickname =
    enc === PIA_NAME_UTF16
      ? decodeUtf16Be(rawName)
      : new TextDecoder('utf-8', { fatal: false }).decode(rawName);

  return {
    size: view.getUint16(0x00, false),
    sysCommVer: h[0x02]!,
    appCommVer: view.getUint16(0x03, false),
    userPassword: h.slice(0x05, 0x15),
    playerLimitEnabled: h[0x15]!,
    numPlayers: h[0x16]!,
    nameSize,
    nameEncoding: enc,
    nickname,
  };
}

function decodeUtf16Be(data: Uint8Array): string {
  const view = new DataView(data.buffer, data.byteOffset, data.length - (data.length % 2));
  let out = '';
  for (let i = 0; i + 1 < data.length; i += 2) out += String.fromCharCode(view.getUint16(i, false));
  return out;
}

export interface BuildAdvertiseDataOptions {
  password?: Uint8Array;
  numPlayers?: number;
  gameData?: Uint8Array;
  code?: string;
}

/**
 * The 132 bytes a searching console advertises: the 0x5C Pia system block and 40 game bytes;
 * reproduces the retail scans byte for byte.
 */
export function buildAdvertiseData(options: BuildAdvertiseDataOptions = {}): Uint8Array {
  let password = options.password ?? new Uint8Array(0);
  let gameData = options.gameData;
  if (options.code) {
    password = userPassword(options.code);
    gameData ??= buildGameData(options.code);
  }
  const header = buildPiaHeader({
    sysCommVer: SYS_COMM_VERSION,
    appCommVer: APP_COMM_VERSION,
    userPassword: password,
    playerLimitEnabled: true,
    numPlayers: options.numPlayers ?? 1,
    nickname: ADVERTISE_NAME,
    nameEncoding: 1,
  });
  const game = gameData ?? new Uint8Array(GAME_DATA_SIZE);
  if (game.length !== GAME_DATA_SIZE) {
    throw new Error(`the game data is ${GAME_DATA_SIZE} bytes, not ${game.length}`);
  }
  const out = new Uint8Array(header.length + game.length);
  out.set(header, 0);
  out.set(game, header.length);
  return out;
}

export interface ParsedAdvertiseData extends DecodedPiaHeader {
  gameData: Uint8Array;
}

/** The system block's fields and the 40 game bytes. */
export function parseAdvertiseData(appData: Uint8Array): ParsedAdvertiseData {
  const header = decodePiaHeader(appData);
  return { ...header, gameData: appData.slice(0x5c, 0x5c + GAME_DATA_SIZE) };
}
