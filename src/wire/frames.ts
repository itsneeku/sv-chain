import { createCipheriv, createDecipheriv } from 'node:crypto';
import { StreamIn, StreamOut } from './stream.ts';
import { decodeMacHeader, emptyMacHeader, encodeMacHeader, type MacHeader } from './mac-header.ts';
import { decodeElements, encodeElements } from './elements.ts';
import { BROADCAST_MAC, ZERO_MAC, type MacAddress } from './mac.ts';
import {
  IEEE80211_FTYPE_DATA,
  IEEE80211_FTYPE_MGMT,
  IEEE80211_STYPE_ACTION,
  IEEE80211_STYPE_ASSOC_REQ,
  IEEE80211_STYPE_ASSOC_RESP,
  IEEE80211_STYPE_AUTH,
  IEEE80211_STYPE_BEACON,
  IEEE80211_STYPE_PROBE_REQ,
  IEEE80211_STYPE_PROBE_RESP,
  RFC1042_SNAP_PREFIX,
  WLAN_STATUS_SUCCESS,
} from './constants.ts';

// --- Management frames ---------------------------------------------------

export interface AssociationRequest {
  target: MacAddress;
  source: MacAddress;
  capabilityInformation: number;
  listenInterval: number;
  elements: Map<number, Uint8Array>;
}

export function encodeAssociationRequest(frame: AssociationRequest): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_ASSOC_REQ,
    address1: frame.target,
    address2: frame.source,
    address3: frame.target,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.u16(frame.capabilityInformation);
  stream.u16(frame.listenInterval);
  stream.write(encodeElements(frame.elements));
  return stream.get();
}

export function decodeAssociationRequest(data: Uint8Array): AssociationRequest {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_ASSOC_REQ) {
    throw new Error('Frame is not an association request');
  }
  return {
    target: header.address1,
    source: header.address2,
    capabilityInformation: stream.u16(),
    listenInterval: stream.u16(),
    elements: decodeElements(stream.readall()),
  };
}

export interface AssociationResponse {
  target: MacAddress;
  source: MacAddress;
  capabilityInformation: number;
  statusCode: number;
  aid: number;
  elements: Map<number, Uint8Array>;
  /** Raw elements appended after `elements`: keeps order, allows duplicate ids. */
  extra: Uint8Array;
}

export function encodeAssociationResponse(frame: AssociationResponse): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_ASSOC_RESP,
    address1: frame.target,
    address2: frame.source,
    address3: frame.source,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.u16(frame.capabilityInformation);
  stream.u16(frame.statusCode);
  stream.u16(frame.aid);
  stream.write(encodeElements(frame.elements));
  stream.write(frame.extra);
  return stream.get();
}

export function decodeAssociationResponse(data: Uint8Array): AssociationResponse {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_ASSOC_RESP) {
    throw new Error('Frame is not an association response');
  }
  return {
    target: header.address1,
    source: header.address2,
    capabilityInformation: stream.u16(),
    statusCode: stream.u16(),
    aid: stream.u16(),
    elements: decodeElements(stream.readall()),
    extra: new Uint8Array(0),
  };
}

export interface ProbeRequest {
  source: MacAddress;
  elements: Map<number, Uint8Array>;
}

export function encodeProbeRequest(frame: ProbeRequest): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_PROBE_REQ,
    address1: BROADCAST_MAC,
    address2: frame.source,
    address3: BROADCAST_MAC,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.write(encodeElements(frame.elements));
  return stream.get();
}

export function decodeProbeRequest(data: Uint8Array): ProbeRequest {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_PROBE_REQ) {
    throw new Error('Frame is not a probe request');
  }
  return { source: header.address2, elements: decodeElements(stream.readall()) };
}

export interface ProbeResponse {
  target: MacAddress;
  source: MacAddress;
  timestamp: bigint;
  beaconInterval: number;
  capabilityInformation: number;
  elements: Map<number, Uint8Array>;
  extra: Uint8Array;
}

export function encodeProbeResponse(frame: ProbeResponse): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_PROBE_RESP,
    address1: frame.target,
    address2: frame.source,
    address3: frame.source,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.u64(frame.timestamp);
  stream.u16(frame.beaconInterval);
  stream.u16(frame.capabilityInformation);
  stream.write(encodeElements(frame.elements));
  stream.write(frame.extra);
  return stream.get();
}

export function decodeProbeResponse(data: Uint8Array): ProbeResponse {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_PROBE_RESP) {
    throw new Error('Frame is not a probe response');
  }
  return {
    target: header.address1,
    source: header.address2,
    timestamp: stream.u64(),
    beaconInterval: stream.u16(),
    capabilityInformation: stream.u16(),
    elements: decodeElements(stream.readall()),
    extra: new Uint8Array(0),
  };
}

export interface BeaconFrame {
  source: MacAddress;
  timestamp: bigint;
  beaconInterval: number;
  capabilityInformation: number;
  elements: Map<number, Uint8Array>;
  extra: Uint8Array;
}

export function encodeBeaconFrame(frame: BeaconFrame): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_BEACON,
    address1: BROADCAST_MAC,
    address2: frame.source,
    address3: frame.source,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.u64(frame.timestamp);
  stream.u16(frame.beaconInterval);
  stream.u16(frame.capabilityInformation);
  stream.write(encodeElements(frame.elements));
  stream.write(frame.extra);
  return stream.get();
}

export function decodeBeaconFrame(data: Uint8Array): BeaconFrame {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_BEACON) {
    throw new Error('Frame is not a beacon frame');
  }
  return {
    source: header.address2,
    timestamp: stream.u64(),
    beaconInterval: stream.u16(),
    capabilityInformation: stream.u16(),
    elements: decodeElements(stream.readall()),
    extra: new Uint8Array(0),
  };
}

/** The 802.11 (open-system) authentication frame — distinct from @sv-chain/ldn's own AuthenticationFrame. */
export interface Dot11AuthenticationFrame {
  target: MacAddress;
  source: MacAddress;
  bssid: MacAddress;
  algorithm: number;
  sequence: number;
  statusCode: number;
  elements: Map<number, Uint8Array>;
}

export function encodeDot11AuthenticationFrame(frame: Dot11AuthenticationFrame): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_AUTH,
    address1: frame.target,
    address2: frame.source,
    address3: frame.bssid,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.u16(frame.algorithm);
  stream.u16(frame.sequence);
  stream.u16(frame.statusCode);
  stream.write(encodeElements(frame.elements));
  return stream.get();
}

export function decodeDot11AuthenticationFrame(data: Uint8Array): Dot11AuthenticationFrame {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_AUTH) {
    throw new Error('Frame is not an authentication frame');
  }
  return {
    target: header.address1,
    source: header.address2,
    bssid: header.address3,
    algorithm: stream.u16(),
    sequence: stream.u16(),
    statusCode: stream.u16(),
    elements: decodeElements(stream.readall()),
  };
}

export function newDot11AuthenticationFrame(): Dot11AuthenticationFrame {
  return {
    target: ZERO_MAC,
    source: ZERO_MAC,
    bssid: ZERO_MAC,
    algorithm: 0,
    sequence: 0,
    statusCode: WLAN_STATUS_SUCCESS,
    elements: new Map(),
  };
}

export interface ActionFrame {
  source: MacAddress;
  action: Uint8Array;
}

export function encodeActionFrame(frame: ActionFrame): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_MGMT,
    subtype: IEEE80211_STYPE_ACTION,
    address1: BROADCAST_MAC,
    address2: frame.source,
    address3: BROADCAST_MAC,
  };
  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));
  stream.write(frame.action);
  return stream.get();
}

export function decodeActionFrame(data: Uint8Array): ActionFrame {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));
  if (header.type !== IEEE80211_FTYPE_MGMT || header.subtype !== IEEE80211_STYPE_ACTION) {
    throw new Error('Frame is not an action frame');
  }
  return { source: header.address2, action: stream.readall() };
}

// --- Data frame (CCMP) ----------------------------------------------------

export interface DataFrame {
  target: MacAddress;
  source: MacAddress;
  bssid: MacAddress;
  fromds: boolean;
  tods: boolean;
  protected: boolean;
  /** Up to a 48-bit packet number. */
  nonce: number;
  keyid: number;
  // The Switch switches to QoS data frames (subtype 8) once the AP advertises WMM;
  // null / QoS-null frames (subtypes 4, 12) carry no payload and are rejected.
  qos: boolean;
  tid: number;
  payload: Uint8Array;
}

export function newDataFrame(): DataFrame {
  return {
    target: ZERO_MAC,
    source: ZERO_MAC,
    bssid: ZERO_MAC,
    fromds: false,
    tods: false,
    protected: false,
    nonce: 0,
    keyid: 0,
    qos: false,
    tid: 0,
    payload: new Uint8Array(0),
  };
}

export function decodeDataFrame(data: Uint8Array): DataFrame {
  const stream = new StreamIn(data, '<');
  const header = decodeMacHeader(stream.read(24));

  if (header.type !== IEEE80211_FTYPE_DATA || (header.subtype !== 0 && header.subtype !== 8)) {
    throw new Error('Frame is not a data frame');
  }
  const qos = header.subtype === 8;
  let tid = 0;
  if (qos) {
    const qosControl = stream.u16();
    tid = qosControl & 0xf;
    if (qosControl & 0x80) throw new Error('A-MSDU data frames are not supported');
  }

  const tods = Boolean(header.flags & 1);
  const fromds = Boolean(header.flags & 2);
  let isProtected = Boolean(header.flags & 0x40);

  const target = header.address1;
  const source = header.address2;
  const bssid = header.address3;

  // Some drivers decrypt the frame without clearing the Protected bit.
  if (bytesEqual(peekSafe(stream, 3), Uint8Array.of(0xaa, 0xaa, 0x03))) {
    isProtected = false;
  }

  let nonce = 0;
  let keyid = 0;
  if (isProtected) {
    const nonceLow = stream.u16();
    const extra = stream.u16();
    const nonceHigh = stream.u32();
    nonce = nonceLow + nonceHigh * 0x10000;

    keyid = (extra >> 14) & 3;
    if (!(extra & 0x2000)) throw new Error('Ext IV was expected in protected frame');
  }

  return {
    target,
    source,
    bssid,
    fromds,
    tods,
    protected: isProtected,
    nonce,
    keyid,
    qos,
    tid,
    payload: stream.readall(),
  };
}

function peekSafe(stream: StreamIn, num: number): Uint8Array {
  return stream.available() < num ? new Uint8Array(0) : stream.peek(num);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function encodeDataFrame(frame: DataFrame): Uint8Array {
  const header: MacHeader = {
    ...emptyMacHeader(),
    type: IEEE80211_FTYPE_DATA,
    address1: frame.target,
    address2: frame.source,
    address3: frame.bssid,
    flags: Number(frame.tods) | (Number(frame.fromds) << 1) | (Number(frame.protected) << 6),
  };

  const stream = new StreamOut('<');
  stream.write(encodeMacHeader(header));

  if (frame.protected) {
    const extra = 0x2000 | (frame.keyid << 14);
    stream.u16(frame.nonce % 0x10000);
    stream.u16(extra);
    stream.u32(Math.floor(frame.nonce / 0x10000));
  }

  stream.write(frame.payload);
  return stream.get();
}

function dataFrameNonce(frame: DataFrame): Uint8Array {
  const out = new Uint8Array(13);
  out[0] = frame.qos ? frame.tid : 0; // Priority = TID for QoS data
  out.set(frame.source, 1);
  let n = frame.nonce;
  for (let i = 5; i >= 0; i--) {
    out[7 + i] = n % 256;
    n = Math.floor(n / 256);
  }
  return out;
}

function dataFrameAad(frame: DataFrame): Uint8Array {
  let frameControl = IEEE80211_FTYPE_DATA << 2;
  if (frame.qos) frameControl |= 8 << 4;
  frameControl |= Number(frame.tods) << 8;
  frameControl |= Number(frame.fromds) << 9;
  frameControl |= Number(frame.protected) << 14;

  const stream = new StreamOut('<');
  stream.u16(frameControl);
  stream.write(frame.target);
  stream.write(frame.source);
  stream.write(frame.bssid);
  stream.pad(2); // Fragment number
  if (frame.qos) stream.u16(frame.tid); // QoS control, TID only [802.11-2016 12.5.3.3.3]
  return stream.get();
}

/** Returns a new, decrypted frame. `frame` must be protected. */
export function decryptDataFrame(frame: DataFrame, key: Uint8Array): DataFrame {
  if (!frame.protected) return frame;

  const ciphertext = frame.payload.slice(0, -8);
  const mac = frame.payload.slice(-8);

  const decipher = createDecipheriv('aes-128-ccm', key, dataFrameNonce(frame), { authTagLength: 8 });
  decipher.setAuthTag(mac);
  decipher.setAAD(dataFrameAad(frame), { plaintextLength: ciphertext.length });
  const payload = concatBytes([decipher.update(ciphertext), decipher.final()]);

  return { ...frame, protected: false, payload };
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

/**
 * Some monitor drivers deliver hardware-decrypted frames with the Protected bit, CCMP header
 * and MIC still in place; decode consumed the header, this strips the MIC. Returns the possibly
 * updated frame and whether it matched.
 */
export function acceptDecryptedCcmp(frame: DataFrame): { frame: DataFrame; accepted: boolean } {
  if (!frame.protected || !startsWith(frame.payload, RFC1042_SNAP_PREFIX)) {
    return { frame, accepted: false };
  }
  if (frame.payload.length < 16) {
    throw new Error('Decrypted protected frame is too short');
  }
  return { frame: { ...frame, protected: false, payload: frame.payload.slice(0, -8) }, accepted: true };
}

function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[i] !== prefix[i]) return false;
  return true;
}

/** Returns a new, encrypted frame. `frame` must not already be protected. */
export function encryptDataFrame(
  frame: DataFrame,
  key: Uint8Array,
  packetNumber: number,
  keyid: number,
): DataFrame {
  if (frame.protected) throw new Error('Data frame is already protected');

  const next: DataFrame = { ...frame, protected: true, nonce: packetNumber, keyid };

  const cipher = createCipheriv('aes-128-ccm', key, dataFrameNonce(next), { authTagLength: 8 });
  cipher.setAAD(dataFrameAad(next), { plaintextLength: next.payload.length });
  const ciphertext = concatBytes([cipher.update(next.payload), cipher.final()]);
  const mac = cipher.getAuthTag();

  return { ...next, payload: concatBytes([ciphertext, mac]) };
}

// --- SNAP header ------------------------------------------------------------

export interface SnapHeader {
  oui: number;
  protocol: number;
  payload: Uint8Array;
}

export function encodeSnapHeader(snap: SnapHeader): Uint8Array {
  const stream = new StreamOut('>');
  stream.write(Uint8Array.of(0xaa, 0xaa, 0x03));
  stream.u24(snap.oui);
  stream.u16(snap.protocol);
  stream.write(snap.payload);
  return stream.get();
}

export function decodeSnapHeader(data: Uint8Array): SnapHeader {
  const stream = new StreamIn(data, '>');
  if (!bytesEqual(stream.read(3), Uint8Array.of(0xaa, 0xaa, 0x03))) {
    throw new Error('SNAP extension is required');
  }
  return { oui: stream.u24(), protocol: stream.u16(), payload: stream.readall() };
}

