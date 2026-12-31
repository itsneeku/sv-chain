/**
 * The ESP32 board's serial protocol: framing, the message ids, and the payloads we build.
 *
 * Ported from pokeldn's `ldn/esp32.py`, which is the host side that talks to the firmware in
 * `firmware/esp32/main/radio.c` and `wire.c`. Nothing here does I/O, so every byte it produces is
 * byte-diffed against that Python.
 *
 * A frame is `COBS(type ‖ payload ‖ crc32le(type ‖ payload))` followed by a `0x00` delimiter.
 *
 * Only the commands this project needs are here. BAUD, AP_START, AP_KICK, RAW_TX, BENCH, LED,
 * DISPLAY, BEACON and the BLE transport are deliberately absent: we join a console's network, we
 * never host one, and we have no screen.
 */

import { crc32 } from 'node:zlib';
import type { MacAddress } from './driver.ts';

/** The firmware's own PROTOCOL_VERSION; HELLO's reply must carry this. */
export const PROTOCOL_VERSION = 1;

export const CMD_HELLO = 0x01;
export const CMD_CHANNEL = 0x03;
export const CMD_STA_JOIN = 0x04;
export const CMD_STOP = 0x05;
export const CMD_ETH_TX = 0x08;
export const CMD_SNIFF = 0x0a;
export const CMD_STATUS = 0x0b;
/**
 * Fed every second. The firmware arms its watchdog on the first ALIVE and brings the network down
 * if the host then goes quiet for 5 seconds (`radio.c` HOST_AWAY_US, `esp32.py:32-34`). Firmware
 * older than 1.4.0 does not know the command and answers "unsupported" — harmless, but we only
 * start the loop when the board's HELLO reports 1.4.0 or newer, as pokeldn does.
 */
export const CMD_ALIVE = 0x0f;

/** The first firmware that watches the host; below it, do not send ALIVE. */
export const ALIVE_FIRMWARE: readonly number[] = [1, 4, 0];
/** How often ALIVE goes out, in ms (`esp32.py` ALIVE_EVERY = 1.0). */
export const ALIVE_EVERY_MS = 1000;

export const MSG_INFO = 0x81;
export const MSG_RESULT = 0x82;
export const MSG_LOG = 0x83;
export const MSG_RX_MGMT = 0x84;
export const MSG_RX_ETH = 0x85;
export const MSG_LINK = 0x86;
export const MSG_STATUS = 0x89;
/** Flow control we do NOT act on; see `esp32-link.ts`'s note on CREDIT. Named so a received one
 * can be recognised and ignored rather than logged as a surprise. */
export const MSG_CREDIT = 0x8b;
export const MSG_RX_SNIFF = 0x8c;

/** `LINK` down with this reason means the board gave up waiting for the association. */
export const LINK_TIMEOUT = 0xffff;
/** `LINK` down with this reason means the CCMP key would not install. */
export const LINK_KEY_FAILED = 0xfffe;

/** The largest payload the firmware's wire layer accepts (`wire.h` WIRE_MAX_PAYLOAD). */
export const WIRE_MAX_PAYLOAD = 1600;

// --- Framing -------------------------------------------------------------------------------

/**
 * COBS, byte for byte as `esp32.py:140-150` does it: each run of non-zero bytes becomes a length
 * byte and its bytes, with a run of 254 or more split by a 0xFF marker.
 */
export function cobsEncode(data: Uint8Array): Uint8Array {
  const out: number[] = [];
  for (const whole of splitOnZero(data)) {
    let block = whole;
    while (block.length >= 254) {
      out.push(255);
      for (let i = 0; i < 254; i++) out.push(block[i]!);
      block = block.subarray(254);
    }
    out.push(block.length + 1);
    for (const byte of block) out.push(byte);
  }
  return Uint8Array.from(out);
}

/** The inverse of `cobsEncode`. Throws on a block whose length byte does not fit the data. */
export function cobsDecode(data: Uint8Array): Uint8Array {
  const out: number[] = [];
  let i = 0;
  while (i < data.length) {
    const code = data[i]!;
    const block = data.subarray(i + 1, i + code);
    if (code === 0 || block.length !== code - 1) throw new Error('bad COBS block');
    for (const byte of block) out.push(byte);
    i += code;
    if (code !== 255 && i < data.length) out.push(0);
  }
  return Uint8Array.from(out);
}

function splitOnZero(data: Uint8Array): Uint8Array[] {
  const parts: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < data.length; i++) {
    if (data[i] === 0) {
      parts.push(data.subarray(start, i));
      start = i + 1;
    }
  }
  parts.push(data.subarray(start));
  return parts;
}

/** One whole frame on the wire, delimiter included. */
export function encodeFrame(type: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  const body = new Uint8Array(1 + payload.length);
  body[0] = type;
  body.set(payload, 1);
  const checksum = crc32(body) >>> 0;
  const withCrc = new Uint8Array(body.length + 4);
  withCrc.set(body, 0);
  new DataView(withCrc.buffer).setUint32(body.length, checksum, true);
  const encoded = cobsEncode(withCrc);
  const out = new Uint8Array(encoded.length + 1);
  out.set(encoded, 0);
  out[encoded.length] = 0;
  return out;
}

export interface Frame {
  type: number;
  payload: Uint8Array;
}

/** `encoded` excludes the 0x00 delimiter. Throws on a bad COBS block or a bad checksum. */
export function decodeFrame(encoded: Uint8Array): Frame {
  const body = cobsDecode(encoded);
  if (body.length < 5) throw new Error('frame too short');
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const carried = view.getUint32(body.length - 4, true);
  if (carried !== (crc32(body.subarray(0, body.length - 4)) >>> 0)) throw new Error('bad frame checksum');
  return { type: body[0]!, payload: body.subarray(1, body.length - 4) };
}

/**
 * Accumulates bytes and hands back whole frames. Noise and the board's boot text before the first
 * delimiter are dropped, and a frame that fails its checksum is counted in `rejected` rather than
 * thrown — the same contract as `esp32.py`'s `FrameReader`, because a USB line that drops bytes is
 * ordinary, not exceptional.
 */
export class FrameReader {
  private buffer: Uint8Array = new Uint8Array(0);
  rejected = 0;

  feed(data: Uint8Array): Frame[] {
    if (!data.includes(0)) {
      this.buffer = concatBytes(this.buffer, data);
      return [];
    }
    const parts = splitOnZero(data);
    const first = concatBytes(this.buffer, parts[0]!);
    this.buffer = Uint8Array.from(parts[parts.length - 1]!);
    const frames: Frame[] = [];
    for (let i = 0; i < parts.length - 1; i++) {
      const raw = i === 0 ? first : parts[i]!;
      if (raw.length === 0) continue;
      try {
        frames.push(decodeFrame(raw));
      } catch {
        this.rejected++;
      }
    }
    return frames;
  }
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// --- Command payloads ----------------------------------------------------------------------

/** CHANNEL: one byte. The board refuses it unless it is idle, so send STOP first. */
export function channelPayload(channel: number): Uint8Array {
  return Uint8Array.of(channel);
}

export interface StaJoinOptions {
  channel: number;
  bssid: MacAddress;
  /** 32 ASCII characters: the hex text of the 16-byte LDN network id. */
  ssid: Uint8Array;
  /** The 16-byte CCMP key. The board installs it itself once associated. */
  key: Uint8Array;
  /** The address to join under. All zero makes the board pick a random one. */
  mac?: MacAddress | Uint8Array;
  /** Pins the data rate (AP flag bits 3..5); 0 leaves the board's rate control on. */
  rate?: number;
  /** Maximum transmit power in 0.25 dBm units; 0 leaves the driver's maximum. */
  power?: number;
  /** 1 RTS on every frame, 2 no RTS before a retry. */
  flags?: number;
}

/**
 * STA_JOIN: channel, BSSID, SSID, key, our address, and an optional tail.
 *
 * The tail is the reason this is not a fixed struct: the board reads the rate byte only if it is
 * there, the power byte only after that, and the flags byte only after that, so firmware that
 * predates one of them still accepts the rest. `esp32.py:238-246` builds it the same way, and the
 * byte-diff test covers all four lengths.
 */
export function staJoinPayload(options: StaJoinOptions): Uint8Array {
  const { channel, bssid, ssid, key, rate = 0, power = 0, flags = 0 } = options;
  const mac = options.mac ?? new Uint8Array(6);
  if (ssid.length !== 32 || key.length !== 16) {
    throw new Error('an LDN SSID is 32 hex characters and the key 16 bytes');
  }
  const tail = flags ? Uint8Array.of(rate, power, flags) : power ? Uint8Array.of(rate, power) : rate ? Uint8Array.of(rate) : new Uint8Array(0);
  const out = new Uint8Array(1 + 6 + 32 + 16 + 6 + tail.length);
  out[0] = channel;
  out.set(bssid, 1);
  out.set(ssid, 7);
  out.set(key, 39);
  out.set(mac, 55);
  out.set(tail, 61);
  return out;
}

/** SNIFF: channel, then the MAC whose frames to report. Broadcast turns on the census. */
export function sniffPayload(channel: number, mac: MacAddress | Uint8Array): Uint8Array {
  const out = new Uint8Array(7);
  out[0] = channel;
  out.set(mac, 1);
  return out;
}

// --- Inbound messages ----------------------------------------------------------------------

export interface BoardInfo {
  version: number;
  staMac: Uint8Array;
  apMac: Uint8Array;
  chipRevision: number;
  text: string;
}

/** INFO, HELLO's reply. `text` is e.g. `pokeldn-radio esp32c3 version=1.9.3 idf=...`. */
export function parseInfo(payload: Uint8Array): BoardInfo {
  if (payload.length < 14) throw new Error(`INFO is ${payload.length} bytes, expected at least 14`);
  return {
    version: payload[0]!,
    staMac: payload.slice(1, 7),
    apMac: payload.slice(7, 13),
    chipRevision: payload[13]!,
    text: new TextDecoder().decode(payload.subarray(14)),
  };
}

/** The IDF target INFO names: "pokeldn-radio esp32c3 version=..." gives "esp32c3". */
export function boardTarget(info: BoardInfo): string {
  const words = info.text.split(/\s+/);
  const second = words[1];
  return second !== undefined && !second.includes('=') ? second : '';
}

/** The board's "version=1.4.0" as [1, 4, 0]; an empty list when it names none. */
export function firmwareVersion(info: BoardInfo): number[] {
  const word = info.text.split(/\s+/).find((part) => part.startsWith('version='));
  if (!word) return [];
  const parts = word.slice('version='.length).split('.');
  const numbers = parts.map((p) => Number(p));
  return numbers.some((n) => !Number.isInteger(n)) ? [] : numbers;
}

/** True when `version` is at least `floor`; an unknown version (`[]`) is never at least anything. */
export function versionAtLeast(version: readonly number[], floor: readonly number[]): boolean {
  if (version.length === 0) return false;
  for (let i = 0; i < Math.max(version.length, floor.length); i++) {
    const a = version[i] ?? 0;
    const b = floor[i] ?? 0;
    if (a !== b) return a > b;
  }
  return true;
}

export interface ResultMessage {
  command: number;
  /** 0 on success; otherwise an `esp_err_t`, signed. */
  code: number;
}

export function parseResult(payload: Uint8Array): ResultMessage {
  if (payload.length < 5) throw new Error(`RESULT is ${payload.length} bytes, expected 5`);
  return { command: payload[0]!, code: new DataView(payload.buffer, payload.byteOffset).getInt32(1, true) };
}

export interface LinkMessage {
  up: boolean;
  reason: number;
  /** The address the board actually joined under — it picks one when STA_JOIN carried zeros. */
  mac: Uint8Array;
}

export function parseLink(payload: Uint8Array): LinkMessage {
  if (payload.length < 9) throw new Error(`LINK is ${payload.length} bytes, expected 9`);
  return {
    up: payload[0] !== 0,
    reason: new DataView(payload.buffer, payload.byteOffset).getUint16(1, true),
    mac: payload.slice(3, 9),
  };
}

export interface RxManagement {
  channel: number;
  /** Signed dBm. */
  rssi: number;
  /** The 802.11 frame, without its FCS. */
  frame: Uint8Array;
}

/** RX_MGMT: channel, RSSI, then the frame. This is how LDN advertisements reach the host. */
export function parseRxManagement(payload: Uint8Array): RxManagement {
  if (payload.length < 2) throw new Error(`RX_MGMT is ${payload.length} bytes, expected at least 2`);
  return { channel: payload[0]!, rssi: signedByte(payload[1]!), frame: payload.slice(2) };
}

export interface RxSniff extends RxManagement {
  /** 0 legacy, 1 HT, 3 VHT. */
  sigMode: number;
  rate: number;
  /** MCS in bits 0..6, channel-width bit in bit 7. */
  mcsCwb: number;
}

/** RX_SNIFF: the five PHY bytes SNIFF mode prepends, then the frame. */
export function parseRxSniff(payload: Uint8Array): RxSniff {
  if (payload.length < 5) throw new Error(`RX_SNIFF is ${payload.length} bytes, expected at least 5`);
  return {
    channel: payload[0]!,
    rssi: signedByte(payload[1]!),
    sigMode: payload[2]!,
    rate: payload[3]!,
    mcsCwb: payload[4]!,
    frame: payload.slice(5),
  };
}

function signedByte(byte: number): number {
  return byte > 127 ? byte - 256 : byte;
}

/** An Ethernet frame the board took off the air, or one we are about to hand it for ETH_TX. */
export function buildEthernetFrame(target: Uint8Array, source: Uint8Array, etherType: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(14 + payload.length);
  out.set(target, 0);
  out.set(source, 6);
  new DataView(out.buffer).setUint16(12, etherType, false);
  out.set(payload, 14);
  return out;
}
