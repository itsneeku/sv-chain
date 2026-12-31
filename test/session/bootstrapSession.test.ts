// Drives the whole bug-2 + 11-ACK bootstrap orchestration against a hostile
// mock console, end to end, plus the failure paths that actually burned live
// runs: a mock that starts in the worst case, a >=2-exchange self-test, and no
// worker reuse after a resident-VM rung. There is no Python side to byte-diff
// here: every ACK builder and reply parser is already byte-diffed in
// `@sv-chain/entry`'s bootstrap-sequence/overflow tests, so this checks only
// the sequencing —
// order, retries, spray->image transfer, LPUP/self-test source-port routing,
// the pthread_create-reply/LPUP race, and the never-retransmit rule.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { BoundaryError, CleanError } from '../../src/engine/index.ts';
import { buildUploadImageSteps, LOOP_SERVE_LPUP } from '../../src/entry/index.ts';
import { GREETING_SDK_CRC32, GREETING_SDK_TEXT_SIZE, crc32 } from '../../src/serve/index.ts';
import { runBootstrap, type AckSender, type LoopIo } from '../../src/session/bootstrapSession.ts';

const SDK_MEMCPY_VA = 0x581bd0n;
const SDK_MEMMOVE_VA = 0x581f18n;
const EPHEMERAL_PORT = 54321; // an ACK reply's own ephemeral console socket, never loopPort

const MAIN = 0x80400000n;
const SDK = 0x68000000n;
const POINTER = 0x1300020000n;
const PC_IP = '169.254.1.2';
const CONSOLE_IP = '169.254.1.1';
const LOOP_PORT = 34567;
const REPLY_PORT = 31337;

const FAST = {
  gapMs: 0,
  replyTimeoutMs: 100,
  workerTimeoutMs: 100,
  uploadSprayMs: 3,
  uploadSprayIntervalMs: 1,
  selftestCount: 2,
};

function u64le(value: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value) & ((1n << 64n) - 1n), true);
  return out;
}

/** The 36-byte MemoryInfo the real QueryMemory(sdk) returns at the qualify gate. */
function memoryInfo(sdkBase: bigint): Uint8Array {
  const buf = new Uint8Array(36);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, sdkBase, true);
  view.setBigUint64(8, BigInt(GREETING_SDK_TEXT_SIZE), true);
  view.setUint32(16, 3, true); // type
  view.setUint32(20, 0, true); // attributes
  view.setUint32(24, 5, true); // permissions
  return buf;
}

interface MockOptions {
  fixGot?: boolean;
  lostPthread?: boolean;
  wrongPortLpup?: boolean;
  lpupBeforeReply?: boolean;
  selftestMismatch?: boolean;
  dropChunk?: number;
}

/**
 * The worst-case worker: ACK replies come from an ephemeral port (never
 * loopPort), worker traffic (LPUP, self-test echoes) comes from loopPort, every
 * reply has its real byte shape, and the resident image CRC is computed from the
 * bytes the host actually sprayed — so a broken spray loop, mis-ordered chunks,
 * or source-port confusion all fail rather than slip through.
 */
class MockConsole {
  readonly ackSender: AckSender;
  readonly loop: LoopIo;

  private readonly inbound: Array<{ data: Uint8Array; srcPort: number }> = [];
  private readonly waiters: Array<(dg: { data: Uint8Array; srcPort: number } | null) => void> = [];
  private readonly plan: string[];
  private cursor = 0;
  private uploads = 0;
  private collecting = -1;
  private readonly chunks: Uint8Array[] = [];
  private spawned = false;
  private firstCheckGot = true;
  private readonly options: MockOptions;

  constructor(options: MockOptions = {}) {
    this.options = options;
    this.plan = ['malloc', 'sdkpeek', 'upload', 'upload', 'upload', 'check_got'];
    if (options.fixGot) this.plan.push('fix_got', 'check_got');
    this.plan.push('query_sdk', 'crc_sdk', 'check_image_crc', 'zero_resume', 'pthread_create');
    this.ackSender = { send: (message) => this.onAck(message) };
    this.loop = {
      send: (data) => this.onLoopSend(data),
      recv: (ms) => this.recv(ms),
    };
  }

  /** The CRC the driver must see at check_image_crc: computed from the sprayed chunks. */
  assembledCrc(): number {
    const total = this.chunks.reduce((n, c) => n + (c?.length ?? 0), 0);
    const image = new Uint8Array(total);
    let off = 0;
    for (const c of this.chunks) {
      if (c) {
        image.set(c, off);
        off += c.length;
      }
    }
    return crc32(image, 0);
  }

  private async onAck(_message: Uint8Array): Promise<void> {
    const stage = this.plan[this.cursor++];
    switch (stage) {
      case 'malloc':
        this.deliver(u64le(POINTER), EPHEMERAL_PORT);
        return;
      case 'sdkpeek':
        this.deliver(u64le(SDK + SDK_MEMCPY_VA), EPHEMERAL_PORT);
        return;
      case 'upload':
        this.collecting = this.uploads++;
        return; // no reply
      case 'check_got':
        if (this.options.fixGot && this.firstCheckGot) {
          this.firstCheckGot = false;
          this.deliver(u64le(0xdeadbeefn), EPHEMERAL_PORT); // wrong: not sdk+MEMMOVE
        } else {
          this.deliver(u64le(SDK + SDK_MEMMOVE_VA), EPHEMERAL_PORT);
        }
        return;
      case 'fix_got':
        return; // no reply
      case 'query_sdk':
        this.deliver(memoryInfo(SDK), EPHEMERAL_PORT);
        return;
      case 'crc_sdk':
        this.deliver(u64le(GREETING_SDK_CRC32), EPHEMERAL_PORT);
        return;
      case 'check_image_crc':
        this.deliver(u64le(this.assembledCrc()), EPHEMERAL_PORT);
        return;
      case 'zero_resume':
        return; // no reply
      case 'pthread_create':
        if (this.options.lostPthread) return; // reply lost, worker may or may not be up
        if (this.options.lpupBeforeReply) {
          // Race: the worker's LPUP beats pthread_create's own reply onto the wire.
          this.sendLpup();
          this.deliver(u64le(0), EPHEMERAL_PORT);
        } else {
          this.deliver(u64le(0), EPHEMERAL_PORT);
          this.sendLpup();
        }
        this.spawned = true;
        return;
      default:
        throw new Error(`mock has no handler for ACK #${this.cursor} (stage ${stage})`);
    }
  }

  private sendLpup(): void {
    this.deliver(LOOP_SERVE_LPUP, this.options.wrongPortLpup ? EPHEMERAL_PORT : LOOP_PORT);
  }

  private async onLoopSend(data: Uint8Array): Promise<void> {
    if (!this.spawned) {
      // A spray chunk: record the first one of the current upload window, unless
      // this chunk is being deliberately dropped.
      if (this.collecting >= 0 && this.collecting !== this.options.dropChunk && this.chunks[this.collecting] === undefined) {
        this.chunks[this.collecting] = data.slice();
      }
      return;
    }
    // A self-test combined datagram: arg0 is the second u64 of the request record
    // (header is 4 u64, record is fn then arg0 ...), so byte offset 40.
    const arg0 = new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(40, true);
    const echo = this.options.selftestMismatch ? u64le(arg0 + 1n) : u64le(arg0);
    this.deliver(echo, LOOP_PORT);
  }

  private deliver(data: Uint8Array, srcPort: number): void {
    const dg = { data, srcPort };
    const waiter = this.waiters.shift();
    if (waiter) waiter(dg);
    else this.inbound.push(dg);
  }

  private recv(timeoutMs: number): Promise<{ data: Uint8Array; srcPort: number } | null> {
    const queued = this.inbound.shift();
    if (queued) return Promise.resolve(queued);
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const i = this.waiters.indexOf(settle);
        if (i !== -1) this.waiters.splice(i, 1);
        resolve(null);
      }, timeoutMs);
      const settle = (dg: { data: Uint8Array; srcPort: number } | null): void => {
        clearTimeout(timer);
        resolve(dg);
      };
      this.waiters.push(settle);
    });
  }
}

function deps(mock: MockConsole) {
  return {
    ackSender: mock.ackSender,
    loop: mock.loop,
    mainBase: MAIN,
    pcIp: PC_IP,
    consoleIp: CONSOLE_IP,
    loopPort: LOOP_PORT,
    replyPort: REPLY_PORT,
    timing: FAST,
  };
}

test('the full 11-ACK bootstrap reaches a handoff, transferring the image by spray and passing a 2-exchange self-test', { timeout: 20_000 }, async () => {
  const mock = new MockConsole();
  const handoff = await runBootstrap(deps(mock));

  assert.equal(handoff.mainBase, MAIN);
  assert.equal(handoff.sdkBase, SDK);
  assert.equal(handoff.pointer, POINTER);
  assert.equal(handoff.loopPort, LOOP_PORT);
  assert.equal(handoff.replyPort, REPLY_PORT);
  assert.equal(handoff.consoleIp, CONSOLE_IP);
  assert.equal(handoff.pcIp, PC_IP);

  // The handoff CRC is the one the driver built from the real image, and the
  // mock's independently-assembled-from-sprays CRC matched it (check_image_crc
  // passed), so the spray path really moved every image byte.
  const { image } = buildUploadImageSteps(MAIN, SDK, POINTER, PC_IP, LOOP_PORT, REPLY_PORT);
  assert.equal(handoff.imageCrc, image.imageCrc);
  assert.equal(mock.assembledCrc(), image.imageCrc);
});

test('a GOT slot that reads back wrong takes the fix_got detour and then succeeds', { timeout: 20_000 }, async () => {
  const mock = new MockConsole({ fixGot: true });
  const handoff = await runBootstrap(deps(mock));
  assert.equal(handoff.pointer, POINTER);
});

test('an LPUP that races ahead of pthread_create\'s own reply is not lost', { timeout: 20_000 }, async () => {
  const mock = new MockConsole({ lpupBeforeReply: true });
  const handoff = await runBootstrap(deps(mock));
  assert.equal(handoff.pointer, POINTER);
});

test('a lost pthread_create reply is a reboot boundary, never a retransmit', { timeout: 20_000 }, async () => {
  const mock = new MockConsole({ lostPthread: true });
  await assert.rejects(runBootstrap(deps(mock)), (err: unknown) => {
    assert.ok(err instanceof BoundaryError, `expected BoundaryError, got ${err}`);
    assert.match((err as Error).message, /NOT retransmitting/);
    return true;
  });
});

test('an LPUP from the wrong source port never counts as the worker coming up', { timeout: 20_000 }, async () => {
  const mock = new MockConsole({ wrongPortLpup: true });
  await assert.rejects(runBootstrap(deps(mock)), (err: unknown) => {
    assert.ok(err instanceof BoundaryError, `expected BoundaryError, got ${err}`);
    assert.match((err as Error).message, /EADDRINUSE/);
    return true;
  });
});

test('a self-test reply that does not echo arg0 fails before any handoff', { timeout: 20_000 }, async () => {
  const mock = new MockConsole({ selftestMismatch: true });
  await assert.rejects(runBootstrap(deps(mock)), (err: unknown) => {
    assert.ok(err instanceof BoundaryError, `expected BoundaryError, got ${err}`);
    assert.match((err as Error).message, /self-test/);
    return true;
  });
});

test('a dropped upload chunk is caught by the image CRC check, before the spawn', { timeout: 20_000 }, async () => {
  const mock = new MockConsole({ dropChunk: 1 });
  await assert.rejects(runBootstrap(deps(mock)), (err: unknown) => {
    assert.ok(err instanceof CleanError, `expected CleanError, got ${err}`);
    assert.match((err as Error).message, /image CRC mismatch/);
    return true;
  });
});
