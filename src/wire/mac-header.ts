import { StreamIn, StreamOut } from './stream.ts';
import { macAddress, ZERO_MAC, type MacAddress } from './mac.ts';

export interface MacHeader {
  type: number;
  subtype: number;
  flags: number;
  duration: number;
  address1: MacAddress;
  address2: MacAddress;
  address3: MacAddress;
  sequenceControl: number;
}

export function emptyMacHeader(): MacHeader {
  return {
    type: 0,
    subtype: 0,
    flags: 0,
    duration: 0,
    address1: ZERO_MAC,
    address2: ZERO_MAC,
    address3: ZERO_MAC,
    sequenceControl: 0,
  };
}

export function encodeMacHeader(header: MacHeader): Uint8Array {
  const frameControl = (header.type << 2) | (header.subtype << 4) | (header.flags << 8);
  const stream = new StreamOut('<');
  stream.u16(frameControl);
  stream.u16(header.duration);
  stream.write(header.address1);
  stream.write(header.address2);
  stream.write(header.address3);
  stream.u16(header.sequenceControl);
  return stream.get();
}

export function decodeMacHeader(data: Uint8Array): MacHeader {
  const stream = new StreamIn(data, '<');

  const frameControl = stream.u16();
  if (frameControl & 3) {
    throw new Error('Frame has unsupported MAC version number');
  }

  return {
    type: (frameControl >> 2) & 3,
    subtype: (frameControl >> 4) & 0xf,
    flags: frameControl >> 8,
    duration: stream.u16(),
    address1: macAddress(stream.read(6)),
    address2: macAddress(stream.read(6)),
    address3: macAddress(stream.read(6)),
    sequenceControl: stream.u16(),
  };
}
