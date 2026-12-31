/**
 * An offline stand-in for the real resident worker, speaking the exact same
 * UDP wire @sv-chain/serve builds: the legacy combined datagram, the Cut-1
 * fast executor + outbound pulls, resend-B / the lost-exec probe, loader-B
 * (inbound chunk copy, both request-body and big-B targets), Cut-2
 * activate-B (the chunk-loaded big-B executor, final and intermediate
 * passes), barrier-B, resident-VM `longjmp` entries, and the synthetic
 * mount-table object graph `inspect-mounts.cjs` walks.
 *
 * A `longjmp` entry and a `pthread_create` both run the frame that was
 * actually uploaded, gadget by gadget, through `RopMachine` — the resident
 * VM's terminal and result, and a worker's stored values, are the uploaded
 * program's own, not this mock's idea of them.
 *
 * What it still does not model: the console's `nn::fs` service. Anything that
 * reaches it — `svcSendSyncRequest` (`send`) and the CMIF traffic behind it,
 * so `scratch-preflight`, `save-space`, `setup-accounting` and `stage2` —
 * ends in "unknown fn", which is the honest answer; canned replies there
 * would make those rungs pass while proving nothing.
 *
 * A mock must start in the worst case, not the convenient one: memory is zero only where real
 * memory would be zero (lazily, via `ArenaMemory`'s sparse segments), the GOT
 * holds a real resolver-stub value in negative mode rather than zero or a
 * crash, any fn or datagram shape this mock does not model throws rather than
 * silently succeeding, a thread that dies stays unfinished rather than
 * reporting success, and a `longjmp` into a context with no uploaded frame
 * behind it throws unless a test scripted the outcome
 * (`residentTerminal`/`residentResult`/`residentStateWord`).
 */
import type { Socket } from "node:dgram";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import {
  align8,
  ArenaMemory,
  A_REGION_BYTES,
  BARRIER_CHAIN_WORDS,
  BIG_B_END_OFF,
  BIG_B_OFF,
  B_REGION_OFF,
  crc32,
  crc32FixtureBytes,
  expectedResponseLen,
  EXECUTOR_RECORD_WORDS,
  FRAG_ACK_BYTES,
  FRAG_INBOUND_A_MAX,
  FRAG_INBOUND_B_MAX,
  fragTotalFrags,
  LOADER_CHAIN_BYTES,
  LOADER_CHAIN_WORDS,
  LOADER_PAYLOAD_OFF,
  MAX_CALLS,
  OUTPUT_WORST_END_OFF,
  packWordsLE,
  parseRequest,
  readU64LEBig,
  REQUEST_HEADER_BYTES,
  RESIDENT_BASE_OFF,
  RESIDENT_DONE_VALUE,
  RESUME_CTX_BYTES,
  RESUME_CTX_OFF,
  STAGING_OFF,
  viewOf,
  ENVELOPE_OFF,
  FRAG_HEADER_BYTES,
  FRAG_MAGIC,
  FRAG_PAYLOAD_MAX,
  GREETING_GOT_OFFSET_FROM_MAIN,
  GREETING_SDK_CRC32,
  OUTPUT_OFFSET,
  REQUEST_MAGIC,
  REQUEST_OFFSET,
} from "../serve/index.ts";
import {
  MAIN_G_BR_X6,
  MAIN_G_ENTRY,
  MAIN_G_MOV_X1_X19,
  MAIN_G_RET,
  MAIN_G_STORE_X0_X19,
  MAIN_G_STP_X0_X1,
  SDK_CRC32_VA,
  SDK_LONGJMP_BODY_VA,
  SDK_MEMCPY_VA,
  SDK_MEMMOVE_VA,
  SDK_MULTIPOP_VA,
  SDK_PTHREAD_EXIT_VA,
  SDK_QUERY_MEMORY_VA,
  SDK_SENDTO_VA,
  SDK_TEXT_SIZE,
} from "../violet/index.ts";
import { isRopContext, RopMachine, type RopGadgets } from "./rop-machine.ts";

const PULL_WORDS = 42;
/** A recognizable non-memmove value for negative mode: `main`'s own entry point, never a real import target. */
const NEGATIVE_MODE_RESOLVER_STUB_OFFSET = 0x396c40;
const EXECUTOR_OVERHEAD_WORDS = 46;
/** Far from any P/main/sdk range a caller would plausibly choose, so `allocate` never collides with a declared region. */
const HEAP_BASE = 0x5000000000;

// ---- affinity.cjs's inline svc wrappers — not in any *-code.json table ----
const AFFINITY_SVC_WRAPPERS: ReadonlyArray<{ offset: number; bytes: string }> = [
  { offset: 0x3cd860, bytes: "e007bfa9c10100d4e30340f9610000b9e30740f9620000f9ff430091c0035fd6" },
  { offset: 0x3cd880, bytes: "e10100d4c0035fd6" },
  // RO-path svc wrappers: cancel, wait, threadId, eventClear, eventSignal.
  { offset: 0x3cd8f0, bytes: "210300d4c0035fd6" },
  { offset: 0x3cd8d8, bytes: "e00f1ff8010300d4e20340f9410000b9ff430091c0035fd6" },
  { offset: 0x3cd958, bytes: "e00f1ff8a10400d4e20340f9410000f9ff430091c0035fd6" },
  { offset: 0x3cd898, bytes: "410200d4c0035fd6" },
  { offset: 0x3cd890, bytes: "210200d4c0035fd6" },
];
/** `app/affinity.cjs`'s `getThreadCoreMaskSvc` / `setThreadCoreMaskSvc` — the two inline svc wrappers above, by the offsets that file pins. */
const AFFINITY_GET_CORE_MASK_SVC_OFFSET = 0x3cd860;
const AFFINITY_SET_CORE_MASK_SVC_OFFSET = 0x3cd880;
/** Horizon's `InvalidCoreId` (0xe01) for a core mask outside the process's own. */
const AFFINITY_INVALID_CORE_MASK_RESULT = 0xe01;
/** Farewell path (`src/ladder/farewell.ts`): the two sdk calls it makes. Ghidra /v4.0.0/sdk. */
const SDK_SHOW_APPLICATION_ERROR = 0x182c30;
const SDK_EXIT_PROCESS_IMPL = 0x37af04;
/** `nn::os::GetThreadAvailableCoreMask()`'s process-wide answer. */
const PROCESS_CORE_MASK = 0x3f;
/** The compat-affinity import stub's answer (the SDK's own, pre-firmware-AND, core mask). */
const SDK_CORE_MASK = 0x7;
/** nnCompatThin is a separately-loaded compat module BELOW sdk (not in the Ghidra project; live-verified via the GOT read). */
const NN_COMPAT_THIN_BASE_FROM_SDK = -0xe026000;
const NN_COMPAT_THIN_MAPPING_SIZE = 0x40000;

// ---- resident-VM core layout (shared/resident-vm.cjs's CORE) ----
/** `CORE.result` (96 = 0x60). */
const RESIDENT_CORE_RESULT_OFF = 0x60;
/** `CORE.terminal` (104 = 0x68). */
const RESIDENT_CORE_TERMINAL_OFF = 0x68;

// ---- synthetic mount-table graph ----------------------
/** Violet's session-manager vtable, confirmed live (inspect-mounts.cjs's own `nn::fs` session-manager check). */
const MOUNT_MANAGER_VTABLE_OFF = 0xc9aaf8;
const MOUNT_ROMFS_IMPL_VTABLE_OFF = 0xc978d8;
const MOUNT_STORAGE_WRAPPER_VTABLE_OFF = 0xc98488;
const MOUNT_CMIF_PROXY_VTABLE_OFF = 0xc991f0;
/** Violet mounts its filesystems under GameFreak's own raw names; inspect-mounts.cjs relabels "data"->"rom", "save0"->"save". There is no Violet "tmp" mount. */
const MOUNT_RAW_NAMES = ["data", "save0"] as const;

const engineRequire = createRequire(new URL("../../ns2jb/engine/", import.meta.url).pathname);
/** `{allocate, free, getService, send, close, memset, ...}` — the exact bytes `Session.initialize()`'s `verifyCode` checks at `sdk+offset`. Loaded once from the real engine's own data file, the same one it reads live, not retyped here. */
const SDK_FUNCTIONS = engineRequire("./shared/sdk-functions.json") as Record<string, { offset: number; bytes: string }>;
/** `{create, join, memcpy, identity64, store64, ...}` — `app/worker.cjs`'s `verifyWorkerCode` checks these (via `Session.verifyCodeMany`) before any resident-VM/worker-pool rung runs. */
const THREAD_CODE_FUNCTIONS = (engineRequire("./switch2/app/thread-code.json") as { functions: Record<string, { offset: number; bytes: string }> }).functions;
/** `{mountTableOffset, verifiedFunctions}` — the live mount-table list head offset (Ghidra-confirmed) and the mount-inspection walk's own self-check (`inspect-mounts.cjs`): every entry must read back unchanged before the walk even starts. */
const SDK_LAYOUT = engineRequire("./shared/sdk-layout.json") as { mountTableOffset: number; verifiedFunctions: ReadonlyArray<{ offset: number; bytes: string }> };
/** A single `{offset, bytes}` entry (not a map): the SDK's hash function, `app/filesystem.cjs`'s `nativeHashMany`. */
const HASH_CODE = engineRequire("./switch2/app/hash-code.json") as { offset: number; bytes: string };
/** `{initialize, finalize, wait, signal, verify, ...}` — `app/events.cjs`'s own code-verification (worker-pool's generation gates). */
const EVENT_CODE_FUNCTIONS = (engineRequire("./switch2/app/event-code.json") as { functions: Record<string, { offset: number; bytes: string }> }).functions;
/** `{tick, frequency, priority}` — timing helpers some stage modules verify. */
const TIMING_CODE_FUNCTIONS = (engineRequire("./switch2/app/timing-code.json") as { functions: Record<string, { offset: number; bytes: string }> }).functions;
/** `{"nn::os::GetThreadAvailableCoreMask()": {...}, ...}` — `app/affinity.cjs`'s own code-verification, keyed by mangled-ish C++ names rather than short identifiers. */
const THREAD_SCHEDULING_FUNCTIONS = (engineRequire("./switch2/app/thread-scheduling-reference.json") as { functions: Record<string, { offset: number; bytes: string }> }).functions;
/** `{gotOffset, import, target, symbol, symbolOffsetFromTarget}` — the compatibility-affinity GOT indirection `app/affinity.cjs`'s `verify()` follows into a separately-loaded module below sdk. */
const COMPAT_AFFINITY = engineRequire("./switch2/app/compat-affinity-reference.json") as {
  readonly gotOffset: number;
  readonly symbol: string;
  readonly symbolOffsetFromTarget: number;
  readonly import: { offset: number; bytes: string };
  readonly target: { offset: number; bytes: string };
};
/** `{brX6, stp, str}` — the three `main`-relative gadget byte patterns `app/worker.cjs`'s `mainVerificationEntries()` checks. */
const MAIN_GADGETS = engineRequire("./shared/frames.cjs") as { MAIN_GADGETS: Record<string, { offset: number; bytes: string }> };
const MAIN_QUERY_REGION_SIZE = 0x4700000;

function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const WORD_MASK = (1n << 64n) - 1n;
const U32_MASK = 0xffff_ffffn;
const bool64 = (value: boolean): bigint => (value ? 1n : 0n);

export interface MockConsoleOptions {
  readonly P: number;
  readonly main: number;
  readonly sdk: number;
  readonly mode?: "positive" | "negative";
  readonly host?: string;
  readonly port?: number;
  /**
   * Negative control for the `inspect-mounts` pre-check: the `main` code mapping is
   * `permissions=5` by default (R-X, matching the live rung-1 confirmation —
   * see `@sv-chain/serve/oracle.ts`'s `ArenaMemory`). Set `3` to reproduce the
   * once-wrong mock default and assert the `inspect-mounts` rung's pre-check
   * fails closed instead of passing on the wrong evidence.
   */
  readonly mainPermissions?: number;
}

export interface MockConsoleStats {
  requestsExecuted: number;
  stopPackets: number;
  shutdowns: number;
  unknownFns: number;
  errors: number;
  resendsServed: number;
  probesServed: number;
  fragmentsServed: number;
  loadersProcessed: number;
  activatesRun: number;
  barriersServed: number;
  /** Resident-VM frames actually run through `RopMachine` (scripted outcomes do not count). */
  residentRuns: number;
}

function packMemoryInfo(region: { address: number; size: number; type: number; attributes: number; permissions: number; ipcReferences: number; deviceReferences: number }): Uint8Array {
  const buf = new Uint8Array(36);
  const view = viewOf(buf);
  view.setBigUint64(0, BigInt(region.address), true);
  view.setBigUint64(8, BigInt(region.size), true);
  view.setUint32(16, region.type, true);
  view.setUint32(20, region.attributes, true);
  view.setUint32(24, region.permissions, true);
  view.setUint32(28, region.ipcReferences, true);
  view.setUint32(32, region.deviceReferences, true);
  return buf;
}

function wordsOf(data: Uint8Array): bigint[] {
  const view = viewOf(data);
  const words: bigint[] = [];
  for (let i = 0; i + 8 <= data.length; i += 8) words.push(view.getBigUint64(i, true));
  return words;
}

function u32(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  viewOf(buf).setUint32(0, value >>> 0, true);
  return buf;
}

interface ResidentContext {
  readonly stateBase: number;
  readonly userStateSource: number | null;
}

/**
 * One worker thread `pthread_create` started (`app/native-worker.cjs`'s
 * `launchPreparedAll`, lines 412-416): `handle` is the `pthread_t` the engine
 * reads back and later joins, and it doubles as the address of the thread
 * object whose +0x1b0 word holds the kernel handle `app/affinity.cjs`'s
 * `kernelHandles` copies out.
 */
interface MockThread {
  readonly handle: number;
  readonly kernelHandle: number;
  idealCore: number;
  coreMask: bigint;
  done: boolean;
  exitValue: bigint;
}

/** `app/affinity.cjs`: nothing in particular is requested, the kernel keeps its own choice. */
const IDEAL_CORE_DONT_CARE = 0xffffffff;
/** `app/affinity.cjs`'s `threadHandleOffset`. */
const THREAD_KERNEL_HANDLE_OFFSET = 0x1b0;
const THREAD_OBJECT_BYTES = 0x200;
/** How long a frame may stay parked in one event wait before the mock calls it a hang rather than letting the whole run sit. */
const EVENT_WAIT_TIMEOUT_MS = 30_000;

/**
 * An offline UDP console. Bind it, point a `ConsoleExchange`'s transport at
 * its `port`, and drive the real frozen engine against it.
 */
export class MockConsole {
  readonly P: number;
  readonly main: number;
  readonly sdk: number;
  readonly memory: ArenaMemory;
  readonly stats: MockConsoleStats = {
    requestsExecuted: 0,
    stopPackets: 0,
    shutdowns: 0,
    unknownFns: 0,
    errors: 0,
    resendsServed: 0,
    probesServed: 0,
    fragmentsServed: 0,
    loadersProcessed: 0,
    activatesRun: 0,
    barriersServed: 0,
    residentRuns: 0,
  };
  lastError: Error | null = null;
  /** Worker death is final: once a shutdown-B is seen, every further datagram is an error, never a silent accept. */
  workerAlive = true;

  /** Drop the next N legacy-combined responses before sending (forces resend-B recovery). */
  dropResponsesRemaining = 0;
  /** Drop the next N executor/final-activate frag0 replies after executing (forces the lost-exec probe). */
  dropFrag0Remaining = 0;
  /** Drop one pull-B reply per fragment index present here (decremented to 0 then removed). */
  readonly dropFragmentRemaining = new Map<number, number>();
  /**
   * Scripted resident-VM outcome, for a `longjmp` record whose entry context
   * is a bare address with no uploaded frame behind it (the transport-level
   * tests in `test/engine/exchange-cut2.test.ts`). When a real frame IS there, it is run
   * and these are ignored; when neither holds, `#enterResidentVM` throws
   * rather than inventing an outcome.
   */
  #residentOutcomeScripted = false;
  #residentTerminal = 0;
  #residentResult = 0n;
  #residentStateWord: bigint | null = null;

  get residentTerminal(): number {
    return this.#residentTerminal;
  }
  set residentTerminal(value: number) {
    this.#residentTerminal = value;
    this.#residentOutcomeScripted = true;
  }
  get residentResult(): bigint {
    return this.#residentResult;
  }
  set residentResult(value: bigint) {
    this.#residentResult = value;
    this.#residentOutcomeScripted = true;
  }
  get residentStateWord(): bigint | null {
    return this.#residentStateWord;
  }
  set residentStateWord(value: bigint | null) {
    this.#residentStateWord = value;
    this.#residentOutcomeScripted = true;
  }
  /** One-shot negative control: flip a byte of the next RESUME-context loader write, so the fail-closed read-back in `@sv-chain/engine`'s `ConsoleExchange` must catch it before any executor is sent. */
  corruptNextResumeContext = false;

  /** The five gadgets every engine-built ROP frame is made of (see `rop-machine.ts`). */
  readonly #gadgets: RopGadgets;
  #socket: Socket | null = null;
  #lastCombinedResponse: Uint8Array | null = null;
  #heapNext = HEAP_BASE;
  readonly #allocations = new Map<number, number>();
  /** The 0x1014-byte ApplicationErrorArg of the most recent `ShowApplicationError`, or null — the farewell path's only observable (`src/ladder/farewell.ts`). */
  lastApplicationError: Uint8Array | null = null;
  /** Set once `ExitProcessImpl` is called: on real hardware the process is gone, here it is just a flag the farewell test reads. */
  exited = false;
  /** Loaded extent of the chunk-loaded big-B executor chain, as a byte offset from BIG_B_OFF; 0 means "none loaded yet". */
  #bigbRanges: Array<[number, number]> = [];
  #bigbEnd = 0;
  #bigbResetAllowed = true;
  /** Set only while running the records of a request/pass that contains a `longjmp` entry; cleared immediately after (mirrors the Python mock's `_resident_ctx`). */
  #residentCtx: ResidentContext | null = null;
  readonly #threads = new Map<number, MockThread>();
  #nextKernelHandle = 0x2000;
  /** Resolvers parked in an event wait, by event address; `signal` wakes them. */
  readonly #eventWaiters = new Map<number, Array<() => void>>();

  private constructor(options: MockConsoleOptions, socket: Socket) {
    this.P = options.P;
    this.main = options.main;
    this.sdk = options.sdk;
    this.#gadgets = {
      multipop: this.sdk + SDK_MULTIPOP_VA,
      brX6: this.main + MAIN_G_BR_X6,
      storeResult: this.main + MAIN_G_STORE_X0_X19,
      storeResultPair: this.main + MAIN_G_STP_X0_X1,
      longjmp: this.sdk + SDK_LONGJMP_BODY_VA,
      threadExit: this.sdk + SDK_PTHREAD_EXIT_VA,
    };
    this.#socket = socket;
    // `mainBase` is left out of ArenaMemory's own construction (it would hardcode
    // permissions=5) so `mainPermissions` can reproduce the negative control.
    this.memory = new ArenaMemory({ P: this.P, sdkBase: this.sdk });
    this.memory.addRegion(this.main, MAIN_QUERY_REGION_SIZE, 3, 0, options.mainPermissions ?? 5, 0, 0);
    for (const gadget of Object.values(MAIN_GADGETS.MAIN_GADGETS)) {
      this.memory.write(this.main + gadget.offset, hexBytes(gadget.bytes));
    }
    // Seed sdk text with every sdk-functions.json / thread-code.json /
    // sdk-layout.json verifiedFunctions entry's real bytes at its real offset
    // (so Session.initialize()'s verifyCode loop and app/worker.cjs's
    // verifyWorkerCode/inspect-mounts.cjs's self-check pass without
    // special-casing any of them), then solve the last 4 bytes of the whole
    // region so its real CRC-32 is the one qualify() checks — a real
    // computation over real (if partly synthetic) bytes, never a
    // special-cased return value.
    const sdkTemplate = new Uint8Array(SDK_TEXT_SIZE);
    const seedEntry = (entry: { offset: number; bytes: string }): void => {
      for (let i = 0; i < entry.bytes.length / 2; i++) sdkTemplate[entry.offset + i] = parseInt(entry.bytes.slice(i * 2, i * 2 + 2), 16);
    };
    for (const entry of Object.values(SDK_FUNCTIONS)) seedEntry(entry);
    for (const entry of Object.values(THREAD_CODE_FUNCTIONS)) seedEntry(entry);
    for (const entry of SDK_LAYOUT.verifiedFunctions) seedEntry(entry);
    seedEntry(HASH_CODE);
    for (const entry of Object.values(EVENT_CODE_FUNCTIONS)) seedEntry(entry);
    for (const entry of Object.values(TIMING_CODE_FUNCTIONS)) seedEntry(entry);
    for (const entry of Object.values(THREAD_SCHEDULING_FUNCTIONS)) seedEntry(entry);
    seedEntry(COMPAT_AFFINITY.import);
    for (const entry of AFFINITY_SVC_WRAPPERS) seedEntry(entry);
    this.memory.write(this.sdk, crc32FixtureBytes(SDK_TEXT_SIZE, GREETING_SDK_CRC32, sdkTemplate));
    const mode = options.mode ?? "positive";
    const gotValue = mode === "positive" ? this.sdk + SDK_MEMMOVE_VA : this.main + NEGATIVE_MODE_RESOLVER_STUB_OFFSET;
    this.memory.write(this.main + GREETING_GOT_OFFSET_FROM_MAIN, packWordsLE([gotValue]));
    // Compatibility affinity wrapper: the SDK GOT slot points at a separately-
    // loaded nnCompatThin module below sdk, not at sdk text itself (so it is
    // written directly, never folded into the CRC-32 fixture above).
    const nnCompatBase = this.sdk + NN_COMPAT_THIN_BASE_FROM_SDK;
    const compatTarget = nnCompatBase + COMPAT_AFFINITY.target.offset;
    const compatGot = this.sdk + COMPAT_AFFINITY.gotOffset;
    this.memory.addRegion(nnCompatBase, NN_COMPAT_THIN_MAPPING_SIZE, 3, 0, 5, 0, 0);
    this.memory.addRegion(compatGot, 0x1000, 5, 0, 3, 0, 0);
    this.memory.write(compatTarget, hexBytes(COMPAT_AFFINITY.target.bytes));
    this.memory.write(compatGot, packWordsLE([compatTarget]));
    this.memory.write(compatTarget + COMPAT_AFFINITY.symbolOffsetFromTarget, new TextEncoder().encode(`${COMPAT_AFFINITY.symbol}\0`));
    this.#seedMounts();
    socket.on("message", (data, rinfo) => {
      this.#handle(new Uint8Array(data), rinfo.address, rinfo.port).catch((error) => {
        this.stats.errors++;
        this.lastError = error instanceof Error ? error : new Error(String(error));
      });
    });
  }

  static async start(options: MockConsoleOptions): Promise<MockConsole> {
    const dgram = await import("node:dgram");
    const socket = dgram.createSocket("udp4");
    await new Promise<void>((resolve, reject) => {
      socket.once("error", reject);
      socket.bind(options.port ?? 0, options.host ?? "127.0.0.1", () => {
        socket.off("error", reject);
        resolve();
      });
    });
    return new MockConsole(options, socket);
  }

  get port(): number {
    const socket = this.#socket;
    if (!socket) throw new Error("MockConsole is closed");
    return socket.address().port;
  }

  async close(): Promise<void> {
    const socket = this.#socket;
    this.#socket = null;
    if (socket) await new Promise<void>((resolve) => socket.close(() => resolve()));
  }

  #reply(data: Uint8Array, address: string, port: number): void {
    this.#socket?.send(data, port, address);
  }

  /**
   * Synthetic mount-table object graph for `inspect-mounts.cjs`'s pure-memcpy
   * walk. Builds the live two-mount list (raw names "data"/"save0") the walk reads
   * via `head+8` -> node -> node+8 chain, with each node's name, implementation
   * and service objects wired to the real sdk vtable offsets the walk checks.
   */
  #seedMounts(): void {
    const { sdk, memory } = this;
    const head = sdk + SDK_LAYOUT.mountTableOffset;
    let cursor = sdk + 0x2000000;
    const alloc = (size: number): number => {
      const address = (cursor + 0xff) & ~0xff;
      cursor = address + ((size + 0xff) & ~0xff);
      return address;
    };

    const manager = alloc(0x80);
    const slots = alloc(0x10);
    memory.write(manager, packWordsLE([sdk + MOUNT_MANAGER_VTABLE_OFF]));
    memory.write(manager + 0x5c, u32(3));
    memory.write(manager + 16, packWordsLE([slots]));
    memory.write(slots, u32(5)); // borrowed session id

    const nodes = MOUNT_RAW_NAMES.map((name, index) => {
      const accessor = alloc(0x80);
      const node = accessor + 8;
      const implementation = alloc(0x140);
      const service = alloc(0x80);
      const nameBytes = new Uint8Array(16);
      nameBytes.set(new TextEncoder().encode(name));
      memory.write(node + 0x10, nameBytes);
      memory.write(accessor + 40, packWordsLE([implementation]));
      memory.write(implementation, packWordsLE([sdk + (name === "data" ? MOUNT_ROMFS_IMPL_VTABLE_OFF : MOUNT_STORAGE_WRAPPER_VTABLE_OFF)]));
      memory.write(implementation + 16, packWordsLE([service]));
      memory.write(service, packWordsLE([sdk + (name === "data" ? MOUNT_CMIF_PROXY_VTABLE_OFF : MOUNT_STORAGE_WRAPPER_VTABLE_OFF)]));
      memory.write(service + 16, packWordsLE([manager]));
      memory.write(service + 24, u32(index + 1));
      return { name, accessor, node, implementation, service };
    });
    for (let index = 0; index < nodes.length; index++) {
      const nextNode = index + 1 < nodes.length ? nodes[index + 1]!.node : head;
      memory.write(nodes[index]!.node + 8, packWordsLE([nextNode]));
    }
    memory.write(head + 8, packWordsLE([nodes[0]!.node]));

    // The "data" (rom) mount's implementation carries its own storage-wrapper
    // pair at +0x118/+0x120 (both must agree); its wrapper's +8 is its service.
    const dataNode = nodes.find((n) => n.name === "data")!;
    const dataStorage = alloc(0x10);
    memory.write(dataNode.implementation + 0x118, packWordsLE([dataStorage]));
    memory.write(dataNode.implementation + 0x120, packWordsLE([dataStorage]));
    memory.write(dataStorage, packWordsLE([sdk + MOUNT_STORAGE_WRAPPER_VTABLE_OFF]));
    memory.write(dataStorage + 8, packWordsLE([dataNode.service]));
  }

  // ---- B-shape wire decode (replaces WAIT + the resident worker) ----

  async #handle(datagram: Uint8Array, address: string, port: number): Promise<void> {
    if (!this.workerAlive) {
      throw new Error("worker is not alive (shutdown-B already seen)");
    }
    if (datagram.length < A_REGION_BYTES + 8) {
      throw new Error(`datagram too short: ${datagram.length} B`);
    }
    const aPad = datagram.subarray(0, A_REGION_BYTES);
    const bBytes = datagram.subarray(A_REGION_BYTES);
    // WAIT's own two copies, unconditionally, whatever B shape follows: the
    // whole datagram into P+STAGING_OFF (so a loader-B's trailing payload,
    // beyond the first 512 B, lands at P+B_REGION_OFF+LOADER_PAYLOAD_OFF —
    // STAGING_OFF + A_REGION_BYTES == B_REGION_OFF), then A_PAD's first 0x200
    // B into P+REQUEST_OFFSET.
    this.memory.write(this.P + STAGING_OFF, datagram);
    this.memory.write(this.P + REQUEST_OFFSET, aPad);

    // Loader-B: recognized by its fixed 54-word header shape, independent of
    // A_PAD content (a real request's B region never matches this exactly).
    if (bBytes.length >= LOADER_CHAIN_BYTES) {
      const words54 = wordsOf(bBytes.subarray(0, LOADER_CHAIN_WORDS * 8));
      if (this.#isLoaderWords(words54)) {
        this.#handleLoader(bBytes, words54, address, port);
        return;
      }
    }
    if (bBytes.length % 8 === 0 && bBytes.length >= 8) {
      const words = wordsOf(bBytes);
      if (this.#isActivateWords(words)) {
        await this.#handleActivate(words, address, port);
        return;
      }
      if (words[0] === BigInt(this.main + MAIN_G_MOV_X1_X19) && words[5] === BigInt(this.main + MAIN_G_STP_X0_X1) && words[8] === BigInt(this.sdk + SDK_MULTIPOP_VA)) {
        await this.#handleExecutor(words, bBytes.length / 8, address, port);
        return;
      }
      if (words[0] === BigInt(this.main + MAIN_G_STORE_X0_X19)) {
        this.#handlePull(words, address, port);
        return;
      }
      if (words.length === BARRIER_CHAIN_WORDS && words[0] === BigInt(this.sdk + SDK_MULTIPOP_VA) && words[5] === BigInt(this.P + B_REGION_OFF + 25 * 8) && words[6] === BigInt(FRAG_ACK_BYTES)) {
        this.#handleBarrier(words, address, port);
        return;
      }
      if (words[0] === BigInt(this.sdk + SDK_MULTIPOP_VA)) {
        if (words.includes(BigInt(this.sdk + SDK_PTHREAD_EXIT_VA))) {
          this.workerAlive = false;
          this.stats.shutdowns++;
          return;
        }
        if (words.length === 26 && words[5] === BigInt(this.P + OUTPUT_OFFSET)) {
          this.#handleResend(address, port);
          return;
        }
      }
    }
    const header = readU64LEBig(viewOf(this.memory.read(this.P + REQUEST_OFFSET, 8)), 0);
    if (header === BigInt(REQUEST_MAGIC)) {
      await this.#handleLegacyRequest(address, port);
      return;
    }
    throw new Error("unrecognized datagram-B shape");
  }

  #isLoaderWords(words54: readonly bigint[]): boolean {
    return (
      words54[0] === BigInt(this.sdk + SDK_MULTIPOP_VA) &&
      words54[1] === 0n &&
      words54[2] === 0n &&
      words54[5] === BigInt(this.P + REQUEST_OFFSET) &&
      words54[10] === BigInt(this.sdk + SDK_MEMCPY_VA) &&
      words54[24] === BigInt(this.sdk + SDK_MEMCPY_VA) &&
      words54[19] === BigInt(this.P + B_REGION_OFF + LOADER_PAYLOAD_OFF)
    );
  }

  /** Model loader-B: idempotent chunk copy + 8-B ack, to any arena target (request body, big-B, or the RESUME context). */
  #handleLoader(bBytes: Uint8Array, words54: readonly bigint[], address: string, port: number): void {
    const target = Number(words54[4]!);
    const aLen = Number(words54[6]!);
    const bLen = Number(words54[20]!);
    const ackTag = words54[53]!;
    const trailingLen = bBytes.length - LOADER_CHAIN_BYTES;
    if (!(aLen >= 0 && aLen <= FRAG_INBOUND_A_MAX && bLen >= 0 && bLen <= FRAG_INBOUND_B_MAX && aLen + bLen >= 1)) {
      throw new Error(`loader invalid lengths a=${aLen} b=${bLen}`);
    }
    if (trailingLen !== bLen) throw new Error(`loader trailing length ${trailingLen} != b_len ${bLen}`);
    if (words54[18] !== BigInt(target + aLen)) throw new Error("loader B second memcpy target mismatch");
    if (target < this.P || target + aLen + bLen > this.P + RESIDENT_BASE_OFF) {
      throw new Error(`loader target 0x${target.toString(16)} outside request/big-B/resume arena region`);
    }

    const copyOnce = (): void => {
      // Both copies read from the modeled memory image (WAIT staging).
      const aBytes = this.memory.read(this.P + REQUEST_OFFSET, aLen);
      const bPayload = this.memory.read(this.P + B_REGION_OFF + LOADER_PAYLOAD_OFF, bLen);
      this.memory.write(target, aBytes);
      this.memory.write(target + aLen, bPayload);
    };

    const chunkLen = aLen + bLen;
    const bigbOff = target - (this.P + BIG_B_OFF);
    if (bigbOff >= 0 && target + chunkLen <= this.P + BIG_B_END_OFF) {
      if (this.#bigbResetAllowed) {
        this.#bigbRanges = [];
        this.#bigbResetAllowed = false;
      }
      this.#bigbRanges.push([bigbOff, bigbOff + chunkLen]);
      this.#bigbRanges.sort((a, b) => a[0] - b[0]);
      const merged: Array<[number, number]> = [];
      for (const [start, end] of this.#bigbRanges) {
        const last = merged[merged.length - 1];
        if (last !== undefined && start <= last[1]) last[1] = Math.max(last[1], end);
        else merged.push([start, end]);
      }
      this.#bigbRanges = merged;
      // The decoded chain is the contiguous prefix starting at offset 0.
      this.#bigbEnd = merged.length > 0 && merged[0]![0] === 0 ? merged[0]![1] : 0;
    }

    copyOnce();
    this.stats.loadersProcessed++;
    if (this.corruptNextResumeContext && target === this.P + RESUME_CTX_OFF) {
      this.corruptNextResumeContext = false;
      const corrupted = this.memory.read(target, 1);
      corrupted[0] = (corrupted[0]! ^ 0xff) & 0xff;
      this.memory.write(target, corrupted);
    }
    this.#reply(packWordsLE([ackTag]), address, port);
  }

  /**
   * True when the B chain is a Cut-2 activate stub pivoting to big-B: an
   * inline jmp_buf with pc=main+0x396c40 (MAIN_G_ENTRY) and sp=P+BIG_B_OFF,
   * only recognized once a big-B chain has actually been chunk-loaded (so a
   * legacy datagram can never be mistaken for an activate).
   */
  #isActivateWords(words: readonly bigint[]): boolean {
    if (this.#bigbEnd <= 0) return false;
    const bigB = BigInt(this.P + BIG_B_OFF);
    const entry = BigInt(this.main + MAIN_G_ENTRY);
    return words.includes(bigB) && words.includes(entry);
  }

  /**
   * Decode the chunk-loaded big-B executor chain from modeled memory.
   * Records are recognized by the 14-word call-triple signature (so both the
   * standard final-pass header and the non-final no-write header work):
   * [a0..a3,0,0,fn,0,0,G_BR_X6,G_STP,result_slot,multipop,fd_minus].
   */
  #decodeBigBChain(): { records: Array<{ fn: number; args: [bigint, bigint, bigint, bigint]; slot: number }>; chainWords: bigint[] } {
    if (this.#bigbEnd <= 0) throw new Error("activate: no big-B chain loaded");
    if (this.#bigbEnd % 8 !== 0) throw new Error(`activate: big-B chain length ${this.#bigbEnd} is not 8-aligned`);
    const chainWords = wordsOf(this.memory.read(this.P + BIG_B_OFF, this.#bigbEnd));
    const resultsLo = this.P + OUTPUT_OFFSET;
    const resultsHi = this.P + OUTPUT_WORST_END_OFF;
    const multipop = BigInt(this.sdk + SDK_MULTIPOP_VA);
    const gBrX6 = BigInt(this.main + MAIN_G_BR_X6);
    const gStp = BigInt(this.main + MAIN_G_STP_X0_X1);

    const isRecord = (i: number): boolean => {
      if (i + EXECUTOR_RECORD_WORDS > chainWords.length) return false;
      const slot = Number(chainWords[i + 11]!);
      return chainWords[i + 9] === gBrX6 && chainWords[i + 10] === gStp && chainWords[i + 12] === multipop && slot >= resultsLo && slot < resultsHi && slot % 8 === 0;
    };

    let start = -1;
    for (let i = 0; i < chainWords.length; i++) {
      if (isRecord(i)) {
        start = i;
        break;
      }
    }
    if (start === -1) throw new Error("activate: no big-B executor record triple found in chain");
    const records: Array<{ fn: number; args: [bigint, bigint, bigint, bigint]; slot: number }> = [];
    let i = start;
    while (isRecord(i)) {
      records.push({ fn: Number(chainWords[i + 6]!), args: [chainWords[i]!, chainWords[i + 1]!, chainWords[i + 2]!, chainWords[i + 3]!], slot: Number(chainWords[i + 11]!) });
      i += EXECUTOR_RECORD_WORDS;
    }
    return { records, chainWords };
  }

  /**
   * Model Cut-2 activate-B: enter the chunk-loaded big-B executor. Runs ONLY
   * the records baked into the loaded chain, exactly once; an intermediate
   * pass sends the 8-B completion literal from its SendTo, only the final
   * pass writes the envelope header + frag0.
   */
  async #handleActivate(words: readonly bigint[], address: string, port: number): Promise<void> {
    const { records, chainWords } = this.#decodeBigBChain();
    // The next pass's big-B loaders start a fresh loaded extent; a duplicate
    // activate of the same pass keeps the decoded chain tracked above.
    this.#bigbResetAllowed = true;

    this.#residentCtx = this.#residentContext(records);
    try {
      for (const rec of records) {
        let result: bigint;
        try {
          result = await this.#runCall(rec.fn, rec.args);
        } catch (error) {
          this.stats.unknownFns++;
          throw error;
        }
        this.memory.write(rec.slot, packWordsLE([result]));
      }
    } finally {
      this.#residentCtx = null;
    }
    this.stats.activatesRun++;

    // Locate the SendTo frame after the records: [..., buf, len, 0, sa, 16, SDK_SENDTO, ...].
    const sendtoVA = BigInt(this.sdk + SDK_SENDTO_VA);
    const sendtoIdx = chainWords.findIndex((w) => w === sendtoVA);
    if (sendtoIdx < 5) throw new Error("activate: no SendTo call in big-B chain");
    const bufAddr = Number(chainWords[sendtoIdx - 5]!);
    const length = Number(chainWords[sendtoIdx - 4]!);
    if (length <= 0) throw new Error(`activate: invalid SendTo length ${length}`);

    const isFinal = bufAddr === this.P + ENVELOPE_OFF && length >= 16;
    if (!isFinal) {
      this.#reply(this.memory.read(bufAddr, length), address, port);
      return;
    }

    // Final pass: envelope header [FRAG_MAGIC<<32|nonce, total<<32|0] + frag0
    // payload from OUTPUT. Word0 (magic+nonce) is recoverable from the chain;
    // total/frag0Len come from the request header currently at P+REQUEST_OFFSET.
    const env0 = chainWords.find((w) => w >> 32n === BigInt(FRAG_MAGIC));
    if (env0 === undefined) throw new Error("activate: no FRAG_MAGIC envelope header in chain");
    const reqHeader = viewOf(this.memory.read(this.P + REQUEST_OFFSET, REQUEST_HEADER_BYTES));
    const magic = Number(readU64LEBig(reqHeader, 0));
    const count = Number(readU64LEBig(reqHeader, 8));
    const outputBytes = Number(readU64LEBig(reqHeader, 24));
    if (magic !== REQUEST_MAGIC) throw new Error(`activate: request header magic 0x${magic.toString(16)} invalid`);
    if (!(count >= 1 && count <= MAX_CALLS)) throw new Error(`activate: invalid count ${count}`);
    const respLen = align8(outputBytes) + count * 8;
    const total = fragTotalFrags(respLen);
    const frag0Len = Math.min(respLen, FRAG_PAYLOAD_MAX);
    if (length !== FRAG_HEADER_BYTES + frag0Len) throw new Error(`activate: final SendTo len ${length} != 16+${frag0Len}`);
    const env1 = (BigInt(total) << 32n) | 0n;
    const env = this.P + ENVELOPE_OFF;
    this.memory.write(env, packWordsLE([env0, env1]));
    this.memory.write(env + FRAG_HEADER_BYTES, this.memory.read(this.P + OUTPUT_OFFSET, frag0Len));
    this.stats.requestsExecuted++;
    if (this.dropFrag0Remaining > 0) {
      this.dropFrag0Remaining--;
      return;
    }
    this.#reply(this.memory.read(env, FRAG_HEADER_BYTES + frag0Len), address, port);
  }

  #handleBarrier(words: readonly bigint[], address: string, port: number): void {
    const tag = words[25]!;
    this.stats.barriersServed++;
    this.#reply(packWordsLE([tag]), address, port);
  }

  async #handleLegacyRequest(address: string, port: number): Promise<void> {
    const headerView = viewOf(this.memory.read(this.P + REQUEST_OFFSET, A_REGION_BYTES));
    const magic = Number(readU64LEBig(headerView, 0));
    if (magic !== REQUEST_MAGIC) throw new Error(`bad request magic 0x${magic.toString(16)}`);
    const count = Number(readU64LEBig(headerView, 8));
    const dataLen = Number(readU64LEBig(headerView, 16));
    if (count === 0) {
      this.stats.stopPackets++;
      return;
    }
    const reqLen = 0x20 + align8(dataLen) + count * 40;
    const req = parseRequest(this.memory.read(this.P + REQUEST_OFFSET, reqLen));
    const alignedOutputBytes = align8(req.outputBytes);
    const results: bigint[] = [];
    for (const rec of req.records) {
      try {
        results.push(await this.#runCall(rec.fn, [BigInt(rec.a0), BigInt(rec.a1), BigInt(rec.a2), BigInt(rec.a3)]));
      } catch (error) {
        this.stats.unknownFns++;
        throw error;
      }
    }
    const response = new Uint8Array(expectedResponseLen(req.count, req.outputBytes));
    response.set(this.memory.read(this.P + OUTPUT_OFFSET, alignedOutputBytes), 0);
    response.set(packWordsLE(results), alignedOutputBytes);
    this.stats.requestsExecuted++;
    this.#lastCombinedResponse = response;
    if (this.dropResponsesRemaining > 0) {
      this.dropResponsesRemaining--;
      return;
    }
    this.#reply(response, address, port);
  }

  #handleResend(address: string, port: number): void {
    this.stats.resendsServed++;
    if (this.#lastCombinedResponse) this.#reply(this.#lastCombinedResponse, address, port);
  }

  /**
   * One call record off the wire. Only a `longjmp` record differs from a
   * plain native call: it is the host entering a resident frame, which runs
   * for as long as that frame takes.
   */
  async #runCall(fn: number, args: readonly bigint[]): Promise<bigint> {
    if (fn === this.sdk + SDK_LONGJMP_BODY_VA) return this.#enterResidentVM(Number(args[0]), args[1] ?? 0n);
    return this.#callNative(fn, args);
  }

  #read64(address: bigint | number): bigint {
    return readU64LEBig(viewOf(this.memory.read(Number(address), 8)), 0);
  }

  #read32(address: bigint | number): bigint {
    return BigInt(viewOf(this.memory.read(Number(address), 4)).getUint32(0, true));
  }

  #write64(address: bigint | number, value: bigint): void {
    this.memory.write(Number(address), packWordsLE([value & WORD_MASK]));
  }

  /**
   * The arithmetic and memory primitives of
   * `sv-chain/ns2jb/engine/switch2/app/thread-code.json`, each one the
   * semantics of the two or three AArch64 instructions whose bytes that file
   * pins (and which `verifyWorkerCode` checks live before any of them runs).
   * Keyed by sdk-relative offset so the engine re-pinning a function moves
   * this model with it.
   */
  #threadPrimitive(offset: number, a: readonly bigint[]): bigint | null {
    const [a0 = 0n, a1 = 0n, a2 = 0n] = a;
    switch (offset) {
      // `ret` — x0 unchanged.
      case THREAD_CODE_FUNCTIONS["identity64"]!.offset:
        return a0;
      // `mov x0,x2; ret`
      case THREAD_CODE_FUNCTIONS["identityArgument2"]!.offset:
        return a2;
      // `cmp x0,x1; cset w0,eq`
      case THREAD_CODE_FUNCTIONS["equal64"]!.offset:
        return bool64(a0 === a1);
      // `and w0,w0,w1`
      case THREAD_CODE_FUNCTIONS["and32"]!.offset:
        return a0 & a1 & U32_MASK;
      // `cmp w0,#0; cset w0,ne`
      case THREAD_CODE_FUNCTIONS["normalizeStatus"]!.offset:
        return bool64((a0 & U32_MASK) !== 0n);
      // `sub x0,x0,#1`
      case THREAD_CODE_FUNCTIONS["decrement64"]!.offset:
        return (a0 - 1n) & WORD_MASK;
      // `sub x0,x0,#8`
      case THREAD_CODE_FUNCTIONS["subtract8"]!.offset:
        return (a0 - 8n) & WORD_MASK;
      // `lsl x0,x1,#3` — turns a 0/1 condition into a 0/8 byte count.
      case THREAD_CODE_FUNCTIONS["scaleBool8"]!.offset:
        return (a1 << 3n) & WORD_MASK;
      // `ldr x0,[x0]` / `ldr w0,[x0]`
      case THREAD_CODE_FUNCTIONS["load64"]!.offset:
        return this.#read64(a0);
      case THREAD_CODE_FUNCTIONS["load32"]!.offset:
        return this.#read32(a0);
      // `str x1,[x0]; ret` / `str w1,[x0]; ret` — both return x0 untouched.
      case THREAD_CODE_FUNCTIONS["store64"]!.offset:
        this.#write64(a0, a1);
        return a0;
      case THREAD_CODE_FUNCTIONS["store32"]!.offset: {
        const word = new Uint8Array(4);
        viewOf(word).setUint32(0, Number(a1 & U32_MASK), true);
        this.memory.write(Number(a0), word);
        return a0;
      }
      // `ldr x8,[x0]; cmp x8,<...>; cset w0,<cond>`
      case THREAD_CODE_FUNCTIONS["memoryEqualValue64"]!.offset:
        return bool64(this.#read64(a0) === a1);
      case THREAD_CODE_FUNCTIONS["memoryEqual64"]!.offset:
        return bool64(this.#read64(a0) === this.#read64(a1));
      case THREAD_CODE_FUNCTIONS["memoryNonzero64"]!.offset:
        return bool64(this.#read64(a0) !== 0n);
      case THREAD_CODE_FUNCTIONS["memoryZero64"]!.offset:
        return bool64(this.#read64(a0) === 0n);
      case THREAD_CODE_FUNCTIONS["memoryNonzero32"]!.offset:
        return bool64(this.#read32(a0) !== 0n);
      case THREAD_CODE_FUNCTIONS["memoryZero32"]!.offset:
        return bool64(this.#read32(a0) === 0n);
      case THREAD_CODE_FUNCTIONS["memoryLessThan64"]!.offset:
        return bool64(this.#read64(a0) < this.#read64(a1));
      // `ldr x8,[x0]; add x8,x8,x1; str x8,[x0]; ret`
      case THREAD_CODE_FUNCTIONS["addMemory64"]!.offset:
        this.#write64(a0, this.#read64(a0) + a1);
        return a0;
      // `ldr x8,[x0]; add x9,x1,x2; add x8,x9,x8; sub x8,x8,#1; str x8,[x0]; ret`
      case THREAD_CODE_FUNCTIONS["decrementMemory64"]!.offset:
        this.#write64(a0, this.#read64(a0) + a1 + a2 - 1n);
        return a0;
      default:
        return null;
    }
  }

  /**
   * Executes one native call exactly as the real `sdk`/`main` target would
   * (mirrors `@sv-chain/serve/oracle.ts`'s memcpy/memmove/query/crc32/ret
   * dispatch, extended with the allocator primitives `Session.initialize()`
   * needs, the thread-code primitives above, and the resident-VM `longjmp`
   * entry). Arguments and the result are full 64-bit words: a VM row's
   * `store64` carries a value no `number` can hold.
   */
  #callNative(fn: number, args: readonly bigint[]): bigint {
    const { main, sdk, memory } = this;
    const [a0 = 0n, a1 = 0n, a2 = 0n, a3 = 0n] = args;
    if (fn === sdk + SDK_MEMCPY_VA || fn === sdk + SDK_MEMMOVE_VA) {
      memory.write(Number(a0), memory.read(Number(a1), Number(a2)));
      return a0;
    }
    if (fn === sdk + SDK_QUERY_MEMORY_VA) {
      const region = memory.queryMemory(Number(a2));
      memory.write(Number(a0), packMemoryInfo(region));
      memory.write(Number(a1), new Uint8Array(4));
      return 0n;
    }
    if (fn === sdk + SDK_CRC32_VA) return BigInt(crc32(memory.read(Number(a1), Number(a2)), Number(a0 & U32_MASK)));
    if (fn === main + MAIN_G_RET) return a0;
    // --- farewell (src/ladder/farewell.ts) ----------------------
    // nn::err::ShowApplicationError: record the 0x1014-byte arg it would hand
    // the error applet. On hardware this blocks until the user dismisses it.
    if (fn === sdk + SDK_SHOW_APPLICATION_ERROR) {
      this.lastApplicationError = memory.read(Number(a0), 0x1014);
      return 0n;
    }
    // ExitProcessImpl: never returns on hardware; here, just a flag.
    if (fn === sdk + SDK_EXIT_PROCESS_IMPL) {
      this.exited = true;
      return 0n;
    }
    if (fn === sdk + SDK_FUNCTIONS["allocate"]!.offset) {
      const align = Number(a1) || 1;
      const bytes = Number(a2);
      const pointer = Math.ceil(this.#heapNext / align) * align;
      this.#heapNext = pointer + bytes;
      this.#allocations.set(pointer, bytes);
      memory.addRegion(pointer, bytes, 5, 0, 3, 0, 0);
      this.#write64(a0, BigInt(pointer));
      return 0n;
    }
    if (fn === sdk + SDK_FUNCTIONS["free"]!.offset) {
      this.#allocations.delete(Number(a0));
      const index = memory.regions.findIndex((r) => r.address === Number(a0));
      if (index >= 0) memory.regions.splice(index, 1);
      return 0n;
    }
    if (fn === sdk + SDK_FUNCTIONS["memset"]!.offset) {
      memory.write(Number(a0), new Uint8Array(Number(a2)).fill(Number(a1 & 0xffn)));
      return a0;
    }
    if (fn === sdk + THREAD_SCHEDULING_FUNCTIONS["nn::os::GetThreadAvailableCoreMask()"]!.offset) return BigInt(PROCESS_CORE_MASK);
    if (fn === sdk + COMPAT_AFFINITY.import.offset) return BigInt(SDK_CORE_MASK);
    if (fn === sdk + HASH_CODE.offset) {
      memory.write(Number(a0), createHash("sha256").update(memory.read(Number(a2), Number(a3))).digest());
      return 0n;
    }
    // Manual-reset light events (app/events.cjs: "stored entirely in our
    // allocation" — a plain 8-byte struct, not a kernel object): byte0 =
    // signaled, byte1 = 1 (manual-reset marker), bytes[4:8] = waiter count.
    if (fn === sdk + EVENT_CODE_FUNCTIONS["initialize"]!.offset) {
      memory.write(Number(a0), new Uint8Array([0, 1, 0, 0, 0, 0, 0, 0]));
      return 0n;
    }
    if (fn === sdk + EVENT_CODE_FUNCTIONS["signal"]!.offset) {
      memory.write(Number(a0), new Uint8Array([1]));
      this.#wakeEventWaiters(Number(a0));
      return 0n;
    }
    if (fn === sdk + EVENT_CODE_FUNCTIONS["clear"]!.offset) {
      memory.write(Number(a0), new Uint8Array([0]));
      return 0n;
    }
    if (fn === sdk + EVENT_CODE_FUNCTIONS["finalize"]!.offset) return 0n;
    // --- threads (app/native-worker.cjs, app/affinity.cjs) ---------------
    if (fn === sdk + THREAD_CODE_FUNCTIONS["create"]!.offset) return this.#threadCreate(Number(a0), Number(a2), Number(a3));
    if (fn === sdk + THREAD_CODE_FUNCTIONS["tryWait"]!.offset) {
      const thread = this.#requireThread(Number(a0));
      return bool64(thread.done);
    }
    if (fn === sdk + THREAD_CODE_FUNCTIONS["join"]!.offset) {
      const thread = this.#requireThread(Number(a0));
      // `joinVM`/`joinVMAll` only join a thread `tryWait` has already called
      // finished, so a join that would block is the engine getting this wrong.
      if (!thread.done) throw new Error(`pthread_join on thread 0x${thread.handle.toString(16)}, which has not finished`);
      if (Number(a1) !== 0) this.#write64(a1, thread.exitValue);
      this.#threads.delete(thread.handle);
      // The joined thread's object is gone: a later read of it is a bug, and
      // QueryMemory should say so rather than still describing a live region.
      const region = memory.regions.findIndex((r) => r.address === thread.handle);
      if (region >= 0) memory.regions.splice(region, 1);
      return 0n;
    }
    // `svcGetThreadCoreMask(out ideal core, out mask, handle)` and
    // `svcSetThreadCoreMask(handle, ideal core, mask)` — the two inline svc
    // wrappers `app/affinity.cjs` pins by its own bytes.
    if (fn === sdk + AFFINITY_GET_CORE_MASK_SVC_OFFSET) {
      const thread = this.#requireThreadByKernelHandle(Number(a2));
      const ideal = new Uint8Array(4);
      viewOf(ideal).setUint32(0, thread.idealCore, true);
      memory.write(Number(a0), ideal);
      this.#write64(a1, thread.coreMask);
      return 0n;
    }
    if (fn === sdk + AFFINITY_SET_CORE_MASK_SVC_OFFSET) {
      const thread = this.#requireThreadByKernelHandle(Number(a0));
      const mask = a2;
      if (mask === 0n || (mask & ~BigInt(PROCESS_CORE_MASK)) !== 0n) {
        // The kernel refuses a mask outside the process's own cores
        // (`nn::os::GetThreadAvailableCoreMask()`), which is exactly what
        // `pinAll`'s readback check exists to catch.
        return BigInt(AFFINITY_INVALID_CORE_MASK_RESULT);
      }
      thread.coreMask = mask;
      thread.idealCore = Number(a1);
      return 0n;
    }
    const primitive = fn >= sdk ? this.#threadPrimitive(fn - sdk, args) : null;
    if (primitive !== null) return primitive;
    throw new Error(`unknown fn 0x${fn.toString(16)} (MockConsole has no model for it)`);
  }

  #requireThread(handle: number): MockThread {
    const thread = this.#threads.get(handle);
    if (!thread) throw new Error(`no such worker thread 0x${handle.toString(16)}`);
    return thread;
  }

  #requireThreadByKernelHandle(kernelHandle: number): MockThread {
    for (const thread of this.#threads.values()) if (thread.kernelHandle === kernelHandle) return thread;
    throw new Error(`no worker thread holds kernel handle 0x${kernelHandle.toString(16)}`);
  }

  /**
   * `pthread_create(out thread, attr, start, arg)` as the engine issues it:
   * `start` is always the sdk `longjmp` body and `arg` the frame's entry
   * context, so the new thread simply enters that frame
   * (`launchPreparedAll`, native-worker.cjs:412-416). It is started on a
   * later turn of the event loop, never inside this call, because the engine
   * captures the thread pointer and the frame's start-gate sentinel in the
   * same request and requires the worker not to have passed its gate yet.
   */
  #threadCreate(slot: number, start: number, entryContext: number): bigint {
    if (start !== this.sdk + SDK_LONGJMP_BODY_VA) {
      throw new Error(`pthread_create start routine 0x${start.toString(16)} is not the sdk longjmp body`);
    }
    if (!isRopContext(this.memory, entryContext, this.#gadgets)) {
      throw new Error(`pthread_create arg 0x${entryContext.toString(16)} is not an uploaded frame's control context`);
    }
    const handle = Math.ceil(this.#heapNext / 8) * 8;
    this.#heapNext = handle + THREAD_OBJECT_BYTES;
    const thread: MockThread = {
      handle,
      kernelHandle: this.#nextKernelHandle++,
      idealCore: IDEAL_CORE_DONT_CARE,
      coreMask: BigInt(PROCESS_CORE_MASK),
      done: false,
      exitValue: 0n,
    };
    this.#threads.set(handle, thread);
    this.memory.addRegion(handle, THREAD_OBJECT_BYTES, 5, 0, 3, 0, 0);
    const kernelHandleWord = new Uint8Array(4);
    viewOf(kernelHandleWord).setUint32(0, thread.kernelHandle, true);
    this.memory.write(handle + THREAD_KERNEL_HANDLE_OFFSET, kernelHandleWord);
    this.#write64(slot, BigInt(handle));
    queueMicrotask(() => {
      void this.#runThread(thread, entryContext);
    });
    return 0n;
  }

  async #runThread(thread: MockThread, entryContext: number): Promise<void> {
    const machine = new RopMachine({
      memory: this.memory,
      gadgets: this.#gadgets,
      call: (fn, args) => this.#callFromFrame(fn, args),
      resumeContext: this.P + RESUME_CTX_OFF,
    });
    try {
      const outcome = await machine.run(entryContext, 1n);
      if (outcome.kind !== "exited") {
        throw new Error(`worker thread 0x${thread.handle.toString(16)} returned through the resume context instead of exiting`);
      }
      thread.exitValue = outcome.value;
      thread.done = true;
    } catch (error) {
      // A thread that died did not finish: `tryWait` keeps saying so, and the
      // engine's own join timeout is what reports it. The error is recorded
      // here so the reason is not lost behind that timeout.
      this.stats.errors++;
      this.lastError = error instanceof Error ? error : new Error(String(error));
    }
  }

  /**
   * The dispatch a running frame gets: everything `#callNative` models, plus
   * the one thing only a thread can do — park in an event wait until someone
   * else signals it (`app/events.cjs`'s `wait`, a real `WaitForAddress`).
   */
  #callFromFrame(fn: number, args: readonly bigint[]): bigint | Promise<bigint> {
    if (fn === this.sdk + EVENT_CODE_FUNCTIONS["wait"]!.offset) return this.#eventWait(Number(args[0]));
    return this.#callNative(fn, args);
  }

  #eventWait(address: number): bigint | Promise<bigint> {
    if (this.memory.read(address, 1)[0] !== 0) return 0n;
    return new Promise<bigint>((resolve, reject) => {
      const timer = setTimeout(() => {
        const waiters = this.#eventWaiters.get(address);
        if (waiters) this.#eventWaiters.set(address, waiters.filter((waiter) => waiter !== wake));
        reject(new Error(`event at 0x${address.toString(16)} was never signalled within ${EVENT_WAIT_TIMEOUT_MS} ms`));
      }, EVENT_WAIT_TIMEOUT_MS);
      timer.unref?.();
      const wake = (): void => {
        clearTimeout(timer);
        resolve(0n);
      };
      const waiters = this.#eventWaiters.get(address);
      if (waiters) waiters.push(wake);
      else this.#eventWaiters.set(address, [wake]);
    });
  }

  #wakeEventWaiters(address: number): void {
    const waiters = this.#eventWaiters.get(address);
    if (!waiters) return;
    this.#eventWaiters.delete(address);
    for (const wake of waiters) wake();
  }

  /**
   * A `longjmp` call record is the host entering the resident VM. The resume
   * slot must already be staged — the real worker
   * has nowhere to come back to otherwise — and then the uploaded core frame
   * is actually run, gadget by gadget, by `RopMachine`: the terminal, result
   * and any state the program writes are the program's own, never this mock's
   * idea of them.
   *
   * `residentTerminal`/`residentResult`/`residentStateWord` remain for the
   * transport-level tests, whose entry context is a bare address with no
   * uploaded frame behind it. They apply only in that case, and only when the
   * test set them; a context that is neither a real frame nor scripted throws.
   */
  async #enterResidentVM(entryContext: number, value: bigint): Promise<bigint> {
    const slot = this.memory.read(this.P + RESUME_CTX_OFF, RESUME_CTX_BYTES);
    if (!slot.some((b) => b !== 0)) {
      throw new Error("resident-VM longjmp entry has no staged resume context");
    }
    if (isRopContext(this.memory, entryContext, this.#gadgets)) {
      const machine = new RopMachine({
        memory: this.memory,
        gadgets: this.#gadgets,
        call: (fn, args) => this.#callFromFrame(fn, args),
        resumeContext: this.P + RESUME_CTX_OFF,
      });
      const outcome = await machine.run(entryContext, value);
      this.stats.residentRuns++;
      if (outcome.kind !== "returned") {
        throw new Error(`resident-VM frame at 0x${entryContext.toString(16)} exited instead of returning through the resume context`);
      }
      return outcome.value;
    }
    const context = this.#residentCtx;
    if (!this.#residentOutcomeScripted) {
      throw new Error(`resident-VM entry context 0x${entryContext.toString(16)} holds no uploaded frame and no outcome was scripted`);
    }
    if (context) {
      this.memory.write(context.stateBase + RESIDENT_CORE_TERMINAL_OFF, packWordsLE([BigInt(this.residentTerminal)]));
      this.memory.write(context.stateBase + RESIDENT_CORE_RESULT_OFF, packWordsLE([this.residentResult]));
      if (this.residentStateWord !== null && context.userStateSource !== null) {
        this.memory.write(context.userStateSource, packWordsLE([this.residentStateWord]));
      }
    }
    return BigInt(RESIDENT_DONE_VALUE);
  }

  /**
   * Derive the resident core's own state-block address plus (if present) the
   * VM program's user-state address from one request/pass's records.
   * `runResidentVM`'s own call order is: memcpy(core state)
   * [, memcpy(VM user state)], longjmp(entry), memcpy(readback, core state)
   * [, memcpy(readback, VM user state)] — so the FIRST memcpy's destination
   * before the longjmp is the core state base, and a memcpy AFTER the longjmp
   * whose source differs from it is reading back the VM's own user state.
   */
  #residentContext(records: ReadonlyArray<{ fn: number; args: readonly [bigint, bigint, bigint, bigint] }>): ResidentContext | null {
    let longjmpIndex = -1;
    let stateBase: number | null = null;
    for (let index = 0; index < records.length; index++) {
      const { fn, args } = records[index]!;
      if (fn === this.sdk + SDK_MEMCPY_VA && stateBase === null) stateBase = Number(args[0]);
      if (fn === this.sdk + SDK_LONGJMP_BODY_VA) longjmpIndex = index;
    }
    if (longjmpIndex === -1 || stateBase === null) return null;
    let userStateSource: number | null = null;
    for (let index = longjmpIndex + 1; index < records.length; index++) {
      const { fn, args } = records[index]!;
      if (fn === this.sdk + SDK_MEMCPY_VA && Number(args[1]) !== stateBase) userStateSource = Number(args[1]);
    }
    return { stateBase, userStateSource };
  }

  async #handleExecutor(words: readonly bigint[], bWords: number, address: string, port: number): Promise<void> {
    const word0 = words[1]!;
    const word1 = words[3]!;
    if (Number(word0 >> 32n) !== FRAG_MAGIC) throw new Error("executor-B header has the wrong magic");
    const count = (bWords - EXECUTOR_OVERHEAD_WORDS) / 14;
    if (!Number.isInteger(count) || count < 1 || count > 5) {
      throw new Error(`executor-B word count ${bWords} does not decode to a valid Cut-1 record count`);
    }
    const alignedOutputBytes = Number(words[10 + 11]!) - this.P - OUTPUT_OFFSET;
    const records: Array<{ fn: number; args: [bigint, bigint, bigint, bigint] }> = [];
    for (let i = 0; i < count; i++) {
      const base = 10 + 14 * i;
      records.push({ fn: Number(words[base + 6]!), args: [words[base]!, words[base + 1]!, words[base + 2]!, words[base + 3]!] });
    }
    this.#residentCtx = this.#residentContext(records);
    try {
      for (let i = 0; i < count; i++) {
        const rec = records[i]!;
        let result: bigint;
        try {
          result = await this.#runCall(rec.fn, rec.args);
        } catch (error) {
          this.stats.unknownFns++;
          throw error;
        }
        this.memory.write(this.P + OUTPUT_OFFSET + alignedOutputBytes + i * 8, packWordsLE([result]));
      }
    } finally {
      this.#residentCtx = null;
    }
    const base2 = 10 + 14 * count;
    const frag0Len = Number(words[base2 + 2]!);
    const env = this.P + ENVELOPE_OFF;
    this.memory.write(env, packWordsLE([word0, word1]));
    this.memory.write(env + FRAG_HEADER_BYTES, this.memory.read(this.P + OUTPUT_OFFSET, frag0Len));
    this.stats.requestsExecuted++;
    if (this.dropFrag0Remaining > 0) {
      this.dropFrag0Remaining--;
      return;
    }
    this.#reply(this.memory.read(env, FRAG_HEADER_BYTES + frag0Len), address, port);
  }

  #handlePull(words: readonly bigint[], address: string, port: number): void {
    if (words.length < PULL_WORDS) throw new Error(`pull-B is ${words.length} words, expected ${PULL_WORDS}`);
    const word1 = words[1]!;
    const index = Number(word1 & 0xffffffffn);
    const outOff = Number(words[7]!) - this.P - OUTPUT_OFFSET;
    const flen = Number(words[8]!);
    const env = this.P + ENVELOPE_OFF;
    // Pull-B never rewrites word0 (magic|nonce) — only word1 (total|index) —
    // which is exactly what makes pull-B[0] a safe lost-exec probe: its reply
    // reveals whatever nonce the last executor actually wrote there.
    this.memory.write(env + 8, packWordsLE([word1]));
    this.memory.write(env + FRAG_HEADER_BYTES, this.memory.read(this.P + OUTPUT_OFFSET + outOff, flen));
    this.stats.fragmentsServed++;
    if (index === 0) this.stats.probesServed++;
    const remaining = this.dropFragmentRemaining.get(index) ?? 0;
    if (remaining > 0) {
      this.dropFragmentRemaining.set(index, remaining - 1);
      return;
    }
    this.#reply(this.memory.read(env, FRAG_HEADER_BYTES + flen), address, port);
  }
}
