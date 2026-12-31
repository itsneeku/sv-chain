import { StreamIn, StreamOut } from '../wire/index.ts';

export interface DisconnectFrame {
  reason: number;
}

export function encodeDisconnectFrame(frame: DisconnectFrame): Uint8Array {
  const stream = new StreamOut('>');
  stream.u24(0x0022aa); // Nintendo
  stream.u16(0x103); // Disconnect frame
  stream.pad(1);

  stream.u8(frame.reason);
  stream.pad(31);
  return stream.get();
}

export function decodeDisconnectFrame(data: Uint8Array): DisconnectFrame {
  const stream = new StreamIn(data, '>');
  if (stream.u24() !== 0x0022aa) throw new Error('Data frame has wrong OUI');
  if (stream.u16() !== 0x103) throw new Error('Data frame is not a disconnect frame');
  stream.pad(1);

  const reason = stream.u8();
  stream.pad(31);
  return { reason };
}
