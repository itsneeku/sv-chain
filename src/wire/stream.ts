// Binary reader/writer matching ldn/streams.py's StreamIn/StreamOut semantics exactly
// (including its zero-extend-on-seek and align-to-boundary behavior), so every frame
// encoder/decoder below reads like a line-for-line port of the Python.

export class ParseError extends Error {}

function isLittleEndian(endian: '<' | '>'): boolean {
  return endian === '<';
}

export class StreamOut {
  private readonly littleEndian: boolean;
  private buf: Uint8Array;
  private len = 0;
  private pos = 0;

  constructor(endian: '<' | '>') {
    this.littleEndian = isLittleEndian(endian);
    this.buf = new Uint8Array(64);
  }

  private ensure(size: number): void {
    if (size <= this.buf.length) return;
    const next = new Uint8Array(Math.max(size, this.buf.length * 2));
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
  }

  get(): Uint8Array {
    return this.buf.slice(0, this.len);
  }

  tell(): number {
    return this.pos;
  }

  /** Seeking past the end zero-extends the buffer, matching the Python StreamOut. */
  seek(pos: number): void {
    this.ensure(pos);
    this.len = Math.max(this.len, pos);
    this.pos = pos;
  }

  skip(num: number): void {
    this.seek(this.pos + num);
  }

  align(num: number): void {
    this.skip((num - (this.pos % num)) % num);
  }

  available(): number {
    return this.len - this.pos;
  }

  eof(): boolean {
    return this.pos >= this.len;
  }

  write(data: Uint8Array): void {
    this.ensure(this.pos + data.length);
    this.buf.set(data, this.pos);
    this.pos += data.length;
    this.len = Math.max(this.len, this.pos);
  }

  pad(num: number, value = 0): void {
    this.write(new Uint8Array(num).fill(value));
  }

  u8(value: number): void {
    this.write(Uint8Array.of(value & 0xff));
  }

  u16(value: number): void {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, value, this.littleEndian);
    this.write(out);
  }

  u32(value: number): void {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, value, this.littleEndian);
    this.write(out);
  }

  u32be(value: number): void {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, value, false);
    this.write(out);
  }

  u64(value: bigint): void {
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, value, this.littleEndian);
    this.write(out);
  }

  u24(value: number): void {
    if (!this.littleEndian) {
      this.u16(value >>> 8);
      this.u8(value & 0xff);
    } else {
      this.u8(value & 0xff);
      this.u16(value >>> 8);
    }
  }

  bool(value: boolean): void {
    this.u8(value ? 1 : 0);
  }
}

export class StreamIn {
  private readonly littleEndian: boolean;
  private readonly data: Uint8Array;
  private pos = 0;

  constructor(data: Uint8Array, endian: '<' | '>') {
    this.littleEndian = isLittleEndian(endian);
    this.data = data;
  }

  tell(): number {
    return this.pos;
  }

  seek(pos: number): void {
    if (pos > this.data.length) throw new ParseError('Buffer overflow');
    this.pos = pos;
  }

  skip(num: number): void {
    this.seek(this.pos + num);
  }

  align(num: number): void {
    this.skip((num - (this.pos % num)) % num);
  }

  eof(): boolean {
    return this.pos === this.data.length;
  }

  available(): number {
    return this.data.length - this.pos;
  }

  peek(num: number): Uint8Array {
    if (this.available() < num) throw new ParseError('Buffer overflow');
    return this.data.slice(this.pos, this.pos + num);
  }

  read(num: number): Uint8Array {
    const out = this.peek(num);
    this.skip(num);
    return out;
  }

  readall(): Uint8Array {
    return this.read(this.available());
  }

  pad(num: number, value = 0): void {
    const data = this.read(num);
    for (const b of data) {
      if (b !== value) throw new ParseError('Incorrect padding');
    }
  }

  u8(): number {
    return this.read(1)[0]!;
  }

  u16(): number {
    const d = this.read(2);
    return new DataView(d.buffer, d.byteOffset, d.byteLength).getUint16(0, this.littleEndian);
  }

  u32(): number {
    const d = this.read(4);
    return new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(0, this.littleEndian) >>> 0;
  }

  u32be(): number {
    const d = this.read(4);
    return new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(0, false) >>> 0;
  }

  u64(): bigint {
    const d = this.read(8);
    return new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(0, this.littleEndian);
  }

  u24(): number {
    if (!this.littleEndian) {
      return (this.u16() << 8) | this.u8();
    }
    return this.u8() | (this.u16() << 8);
  }

  bool(): boolean {
    return this.u8() !== 0;
  }
}
