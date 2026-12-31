/**
 * netlink attribute (NLA) TLV encode/decode. Hand-rolled on purpose: nl80211 and rtnetlink
 * together use a few dozen attributes here, not the thousands a generic netlink library
 * covers, so a purpose-built codec stays smaller and easier to audit than wrapping one.
 */

const NLA_F_NESTED = 1 << 15;
const NLA_F_NET_BYTEORDER = 1 << 14;
const NLA_TYPE_MASK = ~(NLA_F_NESTED | NLA_F_NET_BYTEORDER) & 0xffff;

function pad4(n: number): number {
  return (n + 3) & ~3;
}

export class NlaBuilder {
  private chunks: Uint8Array[] = [];

  private putRaw(type: number, value: Uint8Array): this {
    const len = 4 + value.length;
    const header = new Uint8Array(4);
    new DataView(header.buffer).setUint16(0, len, true);
    new DataView(header.buffer).setUint16(2, type, true);
    this.chunks.push(header, value);
    const padding = pad4(len) - len;
    if (padding > 0) this.chunks.push(new Uint8Array(padding));
    return this;
  }

  u8(type: number, v: number): this {
    return this.putRaw(type, new Uint8Array([v & 0xff]));
  }

  u16(type: number, v: number): this {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, v, true);
    return this.putRaw(type, out);
  }

  u32(type: number, v: number): this {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, v >>> 0, true);
    return this.putRaw(type, out);
  }

  flag(type: number): this {
    return this.putRaw(type, new Uint8Array(0));
  }

  bytes(type: number, v: Uint8Array): this {
    return this.putRaw(type, v);
  }

  string(type: number, v: string): this {
    const encoded = new TextEncoder().encode(v);
    const out = new Uint8Array(encoded.length + 1);
    out.set(encoded, 0);
    return this.putRaw(type, out);
  }

  /** A nested attribute (e.g. NL80211_ATTR_KEY, NL80211_ATTR_MNTR_FLAGS): its value is
   * itself a TLV list built by another `NlaBuilder`. */
  nested(type: number, nested: NlaBuilder): this {
    return this.putRaw(type | NLA_F_NESTED, nested.build());
  }

  build(): Uint8Array {
    const total = this.chunks.reduce((n, c) => n + c.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    return out;
  }
}

/** Parses one flat TLV list into a type -> bytes map. Nested or repeated attributes are
 * decoded by the caller with `parseAttributes` on the slice it gets back. */
export function parseAttributes(data: Uint8Array): Map<number, Uint8Array> {
  const out = new Map<number, Uint8Array>();
  let offset = 0;
  while (data.length - offset >= 4) {
    const view = new DataView(data.buffer, data.byteOffset + offset);
    const len = view.getUint16(0, true);
    const type = view.getUint16(2, true) & NLA_TYPE_MASK;
    if (len < 4 || offset + len > data.length) break;
    out.set(type, data.slice(offset + 4, offset + len));
    const advance = pad4(len);
    if (offset + advance > data.length) break;
    offset += advance;
  }
  return out;
}

export function getU8(attrs: Map<number, Uint8Array>, type: number): number | undefined {
  return attrs.get(type)?.[0];
}

export function getU16(attrs: Map<number, Uint8Array>, type: number): number | undefined {
  const v = attrs.get(type);
  if (!v || v.length < 2) return undefined;
  return new DataView(v.buffer, v.byteOffset).getUint16(0, true);
}

export function getU32(attrs: Map<number, Uint8Array>, type: number): number | undefined {
  const v = attrs.get(type);
  if (!v || v.length < 4) return undefined;
  return new DataView(v.buffer, v.byteOffset).getUint32(0, true);
}

export function getString(attrs: Map<number, Uint8Array>, type: number): string | undefined {
  const v = attrs.get(type);
  if (!v) return undefined;
  let end = v.indexOf(0);
  if (end < 0) end = v.length;
  return new TextDecoder().decode(v.slice(0, end));
}

export function getBytes(attrs: Map<number, Uint8Array>, type: number): Uint8Array | undefined {
  return attrs.get(type);
}
