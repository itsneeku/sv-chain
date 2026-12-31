import { StreamIn, StreamOut } from './stream.ts';

export function encodeElements(elements: ReadonlyMap<number, Uint8Array>): Uint8Array {
  const stream = new StreamOut('<');
  for (const id of Array.from(elements.keys()).sort((a, b) => a - b)) {
    const body = elements.get(id)!;
    stream.u8(id);
    stream.u8(body.length);
    stream.write(body);
  }
  return stream.get();
}

export function decodeElements(data: Uint8Array): Map<number, Uint8Array> {
  const elements = new Map<number, Uint8Array>();
  const stream = new StreamIn(data, '<');
  while (!stream.eof()) {
    const id = stream.u8();
    const length = stream.u8();
    elements.set(id, stream.read(length));
  }
  return elements;
}

export interface RsnElement {
  groupCipherSuite: number;
  pairwiseCipherSuites: readonly number[];
  akmSuites: readonly number[];
  capabilities: number;
}

export function encodeRsnElement(rsn: RsnElement): Uint8Array {
  const stream = new StreamOut('<');
  stream.u16(1); // Version
  stream.u32be(rsn.groupCipherSuite);
  stream.u16(rsn.pairwiseCipherSuites.length);
  for (const suite of rsn.pairwiseCipherSuites) stream.u32be(suite);
  stream.u16(rsn.akmSuites.length);
  for (const suite of rsn.akmSuites) stream.u32be(suite);
  stream.u16(rsn.capabilities);
  return stream.get();
}
