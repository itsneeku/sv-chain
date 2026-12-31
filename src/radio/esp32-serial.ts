/**
 * A `SerialPort` over a Linux tty, with no npm dependency: `stty` puts the line in raw mode and
 * `node:fs` streams carry the bytes.
 *
 * NEVER RUN AGAINST A BOARD. Written from pokeldn's own serial setup and the tty documentation;
 * no ESP32 exists for this project yet, so nothing below has been seen to work. The two places
 * most likely to need a change when a board does arrive are marked UNVERIFIED.
 */

import { createReadStream, createWriteStream } from 'node:fs';
import type { ReadStream, WriteStream } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { SerialPort } from './esp32-link.ts';

const execFileAsync = promisify(execFile);

/** The firmware's own rate (`wire.c`, `.baud_rate = 115200`). We never renegotiate it. */
export const DEFAULT_BAUD = 115200;

/**
 * Opens `path` as a raw byte stream at `baud`.
 *
 * UNVERIFIED: most ESP32 boards reset when DTR or RTS moves, and pyserial clears both before
 * opening for exactly that reason (`esp32.py` `open_serial`). Node's `fs` open has no way to say
 * so, and `stty`'s `-hupcl` only covers lowering DTR on close. If a board resets every time this
 * opens it, that is why, and the fix is a real serial binding or an `open(O_NONBLOCK)` through
 * the package's existing FFI seam.
 */
export async function openTtySerialPort(path: string, baud: number = DEFAULT_BAUD): Promise<SerialPort> {
  // raw: no line discipline, no echo, no flow control, 8N1. clocal: ignore modem control lines.
  // -hupcl: do not drop DTR when the last handle closes, which would reset the board.
  await execFileAsync('stty', ['-F', path, String(baud), 'raw', '-echo', '-echoe', '-echok', 'clocal', '-crtscts', '-hupcl']);
  return new TtySerialPort(path);
}

class TtySerialPort implements SerialPort {
  private readonly input: ReadStream;
  private readonly output: WriteStream;
  private readonly dataListeners = new Set<(data: Uint8Array) => void>();
  private readonly closeListeners = new Set<(error?: Error) => void>();
  private closed = false;

  constructor(path: string) {
    this.input = createReadStream(path);
    this.output = createWriteStream(path);
    this.input.on('data', (chunk) => {
      const bytes = typeof chunk === 'string' ? new TextEncoder().encode(chunk) : new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      for (const listener of [...this.dataListeners]) listener(bytes);
    });
    this.input.on('error', (error) => this.ended(error));
    this.output.on('error', (error) => this.ended(error));
    this.input.on('close', () => this.ended());
  }

  private ended(error?: Error): void {
    if (this.closed) return;
    this.closed = true;
    for (const listener of [...this.closeListeners]) listener(error);
  }

  write(data: Uint8Array): Promise<void> {
    return new Promise((resolve, reject) => {
      this.output.write(data, (error) => (error ? reject(error) : resolve()));
    });
  }

  onData(listener: (data: Uint8Array) => void): () => void {
    this.dataListeners.add(listener);
    return () => this.dataListeners.delete(listener);
  }

  onClose(listener: (error?: Error) => void): () => void {
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  async close(): Promise<void> {
    this.closed = true;
    this.input.destroy();
    await new Promise<void>((resolve) => this.output.end(() => resolve()));
  }
}
