import { StreamIn, StreamOut } from './stream.ts';
import { IEEE80211_RADIOTAP_F_FCS } from './constants.ts';

export interface RadiotapFrame {
  data: Uint8Array;
  mactime?: bigint;
  flags?: number;
  rate?: number;
  frequency?: number;
  channelFlags?: number;
}

export function encodeRadiotap(frame: RadiotapFrame): Uint8Array {
  let present = 0;
  if (frame.mactime !== undefined) present |= 1;
  if (frame.flags !== undefined) present |= 2;
  if (frame.rate !== undefined) present |= 4;
  if (frame.frequency !== undefined) present |= 8;

  const stream = new StreamOut('<');
  stream.u8(0); // Version
  stream.pad(1);
  stream.skip(2); // Length, patched below

  stream.u32(present);

  if (frame.mactime !== undefined) {
    stream.align(8);
    stream.u64(frame.mactime);
  }
  if (frame.flags !== undefined) stream.u8(frame.flags);
  if (frame.rate !== undefined) stream.u8(frame.rate);
  if (frame.frequency !== undefined && frame.channelFlags !== undefined) {
    stream.align(2);
    stream.u16(frame.frequency);
    stream.u16(frame.channelFlags);
  }

  stream.align(8);

  const length = stream.tell();
  stream.write(frame.data);

  const out = stream.get();
  new DataView(out.buffer, out.byteOffset).setUint16(2, length, true);
  return out;
}

export function decodeRadiotap(data: Uint8Array): RadiotapFrame {
  const stream = new StreamIn(data, '<');

  const version = stream.u8();
  if (version !== 0) {
    throw new Error(`Radiotap header has invalid version number: ${version}`);
  }

  stream.pad(1);

  const length = stream.u16();

  let shift = 0n;
  let present = 0n;
  for (;;) {
    const value = stream.u32();
    present |= BigInt(value) << shift;
    if (!(value & 0x80000000)) break;
    shift += 32n;
  }

  const frame: RadiotapFrame = { data: new Uint8Array(0) };

  if (present & 1n) {
    stream.align(8);
    frame.mactime = stream.u64();
  }
  if (present & 2n) frame.flags = stream.u8();
  if (present & 4n) frame.rate = stream.u8();
  if (present & 8n) {
    stream.align(2);
    frame.frequency = stream.u16();
    frame.channelFlags = stream.u16();
  }

  if (stream.tell() > length) {
    throw new Error('Radiotap header has wrong length field');
  }

  stream.seek(length);
  frame.data = stream.readall();

  // A trailing FCS is not part of the MAC payload and must not reach the frame decoders.
  if (frame.flags !== undefined && frame.flags & IEEE80211_RADIOTAP_F_FCS) {
    if (frame.data.length < 4) {
      throw new Error('Radiotap frame is shorter than its FCS');
    }
    frame.data = frame.data.slice(0, -4);
  }

  return frame;
}
