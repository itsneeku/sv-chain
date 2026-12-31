const net = require('node:net');
const HELLO_BYTES = 128;
const MAGIC = 0x31545344;

// TCP may split a record anywhere. A timeout ends the connection; requests
// cannot be replayed because a native operation might already have completed.
class Connection {
  constructor(socket, timeout = 30000) {
    this.socket = socket;
    this.timeout = timeout;
    this.buffer = Buffer.alloc(0);
    socket.setNoDelay(true);
    socket.on('data', bytes => {
      this.buffer = Buffer.concat([this.buffer, bytes]);
      if (this.buffer.length > 0x200000)
        this.fail(Error('Unexpected console output'));
      this.drain();
    });
    socket.on('error', error => this.fail(error));
    socket.on('end', () => this.fail(Error('Console disconnected')));
    socket.on('close', () => this.fail(Error('Console connection closed')));
  }

  fail(error) {
    this.error ||= error;
    if (this.pending) {
      clearTimeout(this.pending.timer);
      this.pending.reject(this.error);
      this.pending = null;
    }
    this.socket.destroy();
  }

  drain() {
    const pending = this.pending;
    if (!pending || this.buffer.length < pending.size) return;
    const bytes = this.buffer.subarray(0, pending.size);
    this.buffer = this.buffer.subarray(pending.size);
    clearTimeout(pending.timer);
    this.pending = null;
    pending.resolve(bytes);
  }

  read(size) {
    if (!Number.isSafeInteger(size) || size < 1 || size > 0x100000)
      return Promise.reject(Error('Invalid response length'));
    if (this.error) return Promise.reject(this.error);
    if (this.pending) return Promise.reject(Error('A console response is already pending'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.fail(Error('Console response timed out; restart the application')), this.timeout);
      this.pending = {size, resolve, reject, timer};
      this.drain();
    });
  }

  write(bytes) {
    if (this.error) return Promise.reject(this.error);
    return new Promise((resolve, reject) => {
      this.socket.write(bytes, error => {
        if (error) {this.fail(error); reject(error);}
        else resolve();
      });
    });
  }

  close() { this.fail(Error('Connection closed')); }
}

function parseHello(bytes) {
  if (bytes.length !== HELLO_BYTES) throw Error('Incomplete console greeting');
  const words = Array.from({length: 16}, (_, index) => bytes.readBigUInt64LE(index * 8));
  if (words.some(value => value > BigInt(Number.MAX_SAFE_INTEGER)))
    throw Error('Console greeting contains an imprecise address');
  const values = words.map(Number);
  const protocol = values[1];
  if (values[0] !== MAGIC || ![1, 2].includes(protocol) || values[2] !== 2)
    throw Error('Wrong launcher protocol or console type');
  const names = ['scratch', 'scratchBytes', 'main', 'sdk', 'got', 'memmove', 'backing', 'controller'];
  const addresses = Object.fromEntries(names.map((name, index) => [name, values[index + 3]]));
  const {scratch, scratchBytes, main, sdk, got, memmove, backing, controller} = addresses;
  for (const address of [scratch, main, sdk, got, memmove, backing, controller]) {
    if (address < 0x1000 || address >= 2 ** 39 || address % 8)
      throw Error('Invalid fresh process address');
  }
  if (scratchBytes !== 0x80000 || scratch + scratchBytes >= 2 ** 39 ||
      scratch % 16 || main % 4096 || sdk % 4096 ||
      // Violet: was SmileBASIC got=main+0x9c92f0, now main+0x46c9a10 (violet-sdk-resolved.json sdk-fields.gotOffsetFromMain; offsets.json main_import_stubs_and_got.memmove.got; Ghidra main GOT 0x71046c9a10)
      got !== main + 0x46c9a10 ||
      // Violet: was SmileBASIC memmove=sdk+0x5872f0, now sdk+0x581f18 (violet-sdk-resolved.json direct-sdk.memmove evidence: real sdk memmove @0x7100581f18, size 380, api_export; Ghidra sdk 0x7100581f18)
      memmove !== sdk + 0x581f18 ||
      // Violet: was SmileBASIC CRC 3925528160 over 0x5e1000, now 4191017850 over sdk text RX mapping 0x5d6000 (NSO text size 0x5d5660 page-rounded to rodata moff 0x5d6000; Ghidra nnutilZlib_crc32 @0x71003e18b0 is zlib CRC-32; no RELATIVE relocs below 0xc84000)
      values[15] !== 4191017850)
    throw Error('Unsupported Violet SDK or bootstrap layout'); // Violet: was SmileBASIC label, now Violet (port scope)
  let residentReturn = null, resumeContext = null;
  if (values[11] !== 0) {
    if (values[11] !== 0x56524331)
      throw Error('Unsupported resident-VM return protocol');
    const offset = values[12];
    if (offset % 16 || offset <= scratchBytes ||
        offset + 0xb0 > 0x100000)
      throw Error('Invalid resident-VM resume context offset');
    residentReturn = 'violet-resume-context';
    resumeContext = scratch + offset;
  }
  return {...addresses, platform: 2, protocol, sdkCrc32: values[15],
    residentReturn, resumeContext};
}

async function listen({host, port, onWaiting, timeout = 10 * 60 * 1000}) {
  if (!net.isIPv4(host)) throw Error('Use the computer\'s LAN IPv4 address');
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw Error('Port must be 1024..65535');
  const pending = new Set();
  const server = net.createServer();
  let timer, finished = false;
  return new Promise((resolve, reject) => {
    const stop = () => {finished = true; clearTimeout(timer); server.close();};
    const fail = error => {
      if (finished) return;
      stop();
      for (const connection of pending) connection.close();
      reject(error);
    };
    server.on('error', fail);
    server.on('connection', socket => {
      if (finished || pending.size >= 4) {socket.destroy(); return;}
      const connection = new Connection(socket, 10000);
      pending.add(connection);
      connection.read(HELLO_BYTES).then(bytes => {
        if (finished) throw Error('Connection wait has ended');
        const addresses = parseHello(bytes);
        pending.delete(connection);
        stop();
        for (const other of pending) other.close();
        // Recursive save-data cleanup can legitimately spend longer than 30
        // seconds deleting and committing the 16 MiB probe tree. Never replay
        // a timed-out native request, but allow it enough time to answer.
        connection.timeout = 120000;
        resolve({connection, addresses});
      }).catch(error => {
        pending.delete(connection); connection.close();
        if (error.message === 'Wrong launcher protocol or console type') fail(error);
      });
    });
    timer = setTimeout(() => fail(Error('No console connected before the listener deadline')), timeout);
    server.listen(port, host, () => {
      try {onWaiting?.();}
      catch (error) {fail(error);}
    });
  });
}

module.exports = {Connection, MAGIC, parseHello, listen};
