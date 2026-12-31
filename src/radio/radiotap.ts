/**
 * Radiotap header decode, and the 802.11 management-frame shapes `scan()` cares about.
 * Mirrors `RadiotapFrame.decode` / `MACHeader.decode` in kinnay's LDN library (`ldn/wlan.py`)
 * bit for bit — same present-bitmap fields (mactime, flags, rate, frequency), nothing more;
 * Python never decodes a signal field either, so neither does this.
 */

import type { MacAddress } from './driver.ts';
import { macFromBytes } from './mac.ts';

const IEEE80211_RADIOTAP_F_FCS = 0x10;

export interface Radiotap {
  flags: number | undefined;
  frequency: number | undefined;
  /** Everything after the radiotap header, with a trailing FCS (if present) already
   * stripped — the raw 802.11 frame. */
  frame: Uint8Array;
}

export function decodeRadiotap(data: Uint8Array): Radiotap | undefined {
  if (data.length < 4 || data[0] !== 0) return undefined; // unknown version

  const view = new DataView(data.buffer, data.byteOffset);
  const length = view.getUint16(2, true);
  if (length > data.length) return undefined;

  let pos = 4;
  let present = 0n;
  let shift = 0n;
  for (;;) {
    if (pos + 4 > data.length) return undefined;
    const word = view.getUint32(pos, true);
    present |= BigInt(word) << shift;
    pos += 4;
    if ((word & 0x8000_0000) === 0) break;
    shift += 32n;
  }

  let flags: number | undefined;
  let frequency: number | undefined;

  if (present & 1n) pos = (pos + 7) & ~7; // mactime: u64, 8-aligned
  if (present & 1n) pos += 8;
  if (present & 2n) {
    if (pos >= data.length) return undefined;
    flags = data[pos];
    pos += 1;
  }
  if (present & 4n) pos += 1; // rate
  if (present & 8n) {
    pos = (pos + 1) & ~1; // frequency: u16, 2-aligned
    if (pos + 4 > data.length) return undefined;
    frequency = view.getUint16(pos, true);
    pos += 4; // frequency + channel_flags
  }

  if (pos > length || length > data.length) return undefined;
  let frame = data.slice(length);
  if (flags !== undefined && (flags & IEEE80211_RADIOTAP_F_FCS) !== 0) {
    if (frame.length < 4) return undefined;
    frame = frame.slice(0, frame.length - 4);
  }

  return { flags, frequency, frame };
}

export const IEEE80211_FTYPE_MGMT = 0;
export const IEEE80211_STYPE_PROBE_RESP = 5;
export const IEEE80211_STYPE_BEACON = 8;
export const IEEE80211_STYPE_ACTION = 13;

/** 802.11's own vendor-specific information element id. */
export const WLAN_EID_VENDOR_SPECIFIC = 221;

export interface InformationElement {
  readonly id: number;
  readonly bytes: Uint8Array;
}

export interface ManagementFrame {
  subtype: number;
  source: MacAddress;
  /**
   * Standard tagged information elements, in frame order, duplicates included — a Map keyed
   * by id would silently drop every element past the first with a given id, and real beacons
   * routinely carry several vendor-specific (221) elements.
   *
   * An Action frame has no information elements at all (its body is category + OUI +
   * payload, not a tagged element) — but `@sv-chain/ldn`'s `scanner.ts` already has a working
   * convention for exactly this: the whole body goes here as one synthesized element under
   * `WLAN_EID_VENDOR_SPECIFIC` (221), the same id a real vendor IE would use. An earlier
   * version of this driver invented a separate `raw` field for this instead; that
   * conflicted with `@sv-chain/ldn`'s own (already-coded) expectation and has been dropped.
   */
  elements: InformationElement[];
}

/** Decodes one 802.11 management frame (post-radiotap). Returns undefined for anything else
 * (data, control, or a management subtype `scan()` has no use for). */
export function parseManagementFrame(data: Uint8Array): ManagementFrame | undefined {
  if (data.length < 24) return undefined;
  const view = new DataView(data.buffer, data.byteOffset);
  const frameControl = view.getUint16(0, true);
  if (frameControl & 3) return undefined; // unsupported MAC version
  const ftype = (frameControl >> 2) & 3;
  const subtype = (frameControl >> 4) & 0xf;
  if (ftype !== IEEE80211_FTYPE_MGMT) return undefined;

  const source = macFromBytes(data, 10);
  const body = data.slice(24);

  let elements: InformationElement[];
  if (subtype === IEEE80211_STYPE_BEACON || subtype === IEEE80211_STYPE_PROBE_RESP) {
    if (body.length < 12) return undefined;
    elements = parseElements(body.slice(12));
  } else {
    elements = [{ id: WLAN_EID_VENDOR_SPECIFIC, bytes: body }];
  }

  return { subtype, source, elements };
}

function parseElements(data: Uint8Array): InformationElement[] {
  const out: InformationElement[] = [];
  let offset = 0;
  while (data.length - offset >= 2) {
    const id = data[offset]!;
    const len = data[offset + 1]!;
    if (offset + 2 + len > data.length) break;
    out.push({ id, bytes: data.slice(offset + 2, offset + 2 + len) });
    offset += 2 + len;
  }
  return out;
}
