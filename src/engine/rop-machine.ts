/**
 * A gadget-level interpreter for the ROP frames the frozen engine uploads.
 *
 * Every frame the engine builds — the linear worker frames of
 * `sv-chain/ns2jb/engine/shared/frames.cjs` (`build`, lines 109-133) and
 * the combined VM arenas of `shared/vm-arena.cjs` (`buildVMArena`'s
 * `putCallFrame`, lines 241-255) — uses one 0x70-byte stack step per native
 * call, always laid out the same way:
 *
 *     +0x00..0x18  x0..x3 (the call's four arguments)
 *     +0x20,+0x28  x4, x5
 *     +0x30        x6 = the function to call
 *     +0x38        x7
 *     +0x40,+0x48  x29, x30 = the `br x6` gadget
 *     +0x50        the result-store gadget
 *     +0x58        the address the result is stored to
 *     +0x60        the next step's `multipop` (or `exit` at the end)
 *
 * and one `jmp_buf`-shaped control context per block, with x30 at +0x58 and
 * sp at +0x68 (`vm-arena.cjs:284-285`, `frames.cjs:122-123`).
 *
 * The gadgets themselves are four fixed instruction sequences, decoded from
 * the bytes `sv-chain/ns2jb/engine/switch2/app/thread-code.json` and
 * `shared/frames.cjs`'s MAIN_GADGETS pin:
 *
 *   multipop  `ldp x0,x1,[sp]; ldp x2,x3,[sp,#16]; ldp x4,x5,[sp,#32];
 *              ldp x6,x7,[sp,#48]; ldp x29,x30,[sp,#64]; add sp,sp,#0x50; ret`
 *   br x6     `ldp x30,x19,[sp],#16; br x6`
 *   str       `str x0,[x19]; ldp x30,x19,[sp],#16; ret`
 *   stp       `stp x0,x1,[x19]; ldp x30,x19,[sp],#16; ret`
 *   longjmp   restores x19/x29/x30/sp from the buffer and returns x1 (or 1).
 *
 * Running those five rules over the uploaded bytes executes the engine's own
 * control flow — islands, byte-selected branches, budget counters and all —
 * rather than modelling it, so a frame the engine changes is a frame this
 * interpreter follows without being told.
 */

const WORD_MASK = (1n << 64n) - 1n;
/** `longjmp` restores x19 at +0x00, x29 at +0x50, x30 at +0x58 and sp at +0x68 (sdk+0x5ae034; `shared/synchronous-call.cjs`'s JMPBUF). */
export const JMPBUF = Object.freeze({ x19: 0x00, x29: 0x50, x30: 0x58, sp: 0x68 });
/** One native call costs four steps (multipop, br x6, the call, the store), so this is ~1.25 M native calls. */
const DEFAULT_STEP_BUDGET = 5_000_000;

export interface RopGadgets {
  /** sdk + thread-code `multipop`. */
  readonly multipop: number;
  /** main + MAIN_GADGETS.brX6. */
  readonly brX6: number;
  /** main + MAIN_GADGETS.str (`str x0,[x19]`). */
  readonly storeResult: number;
  /** main + MAIN_GADGETS.stp (`stp x0,x1,[x19]`). */
  readonly storeResultPair: number;
  /** sdk + thread-code `longjmp`. */
  readonly longjmp: number;
  /** sdk + thread-code `exit` — the `next` word of a frame whose block ends the thread. */
  readonly threadExit: number;
}

export interface RopMemory {
  read(address: number, length: number): Uint8Array;
  write(address: number, data: Uint8Array): void;
}

/**
 * Runs one native function and returns x0. Must throw for a function it does
 * not model. A function that blocks on the console (an event wait) returns a
 * promise, and the frame stays suspended at that call until it settles — the
 * same place a real thread would be parked.
 */
export type NativeDispatch = (fn: number, args: readonly bigint[]) => bigint | Promise<bigint>;

export interface RopMachineOptions {
  readonly memory: RopMemory;
  readonly gadgets: RopGadgets;
  readonly call: NativeDispatch;
  /**
   * The `jmp_buf` a finished program longjmps through to hand control back to
   * whoever entered it (the RESUME slot at P+0xEFF00). Reaching it ends
   * the run with the longjmp's own value, which is what the entering native
   * call returns.
   */
  readonly resumeContext: number;
  readonly stepBudget?: number;
}

export type RopOutcome =
  /** longjmp'd through `resumeContext`: `value` is what the entering call returns. */
  | { readonly kind: "returned"; readonly value: bigint; readonly steps: number }
  /** Ran off the end of a frame into `exit`: `value` is the thread's exit value. */
  | { readonly kind: "exited"; readonly value: bigint; readonly steps: number };

/** True when `context` holds a control context one of these frames can be entered through. */
export function isRopContext(memory: RopMemory, context: number, gadgets: RopGadgets): boolean {
  if (!Number.isSafeInteger(context) || context <= 0 || context % 8 !== 0) return false;
  const buffer = memory.read(context, JMPBUF.sp + 8);
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  return view.getBigUint64(JMPBUF.x30, true) === BigInt(gadgets.multipop) && view.getBigUint64(JMPBUF.sp, true) !== 0n;
}

export class RopMachine {
  readonly #memory: RopMemory;
  readonly #gadgets: RopGadgets;
  readonly #call: NativeDispatch;
  readonly #resumeContext: number;
  readonly #stepBudget: number;
  /** x0..x7. */
  readonly #x = new BigUint64Array(8);
  #x19 = 0n;
  #x29 = 0n;
  #x30 = 0n;
  #sp = 0n;

  constructor(options: RopMachineOptions) {
    this.#memory = options.memory;
    this.#gadgets = options.gadgets;
    this.#call = options.call;
    this.#resumeContext = options.resumeContext;
    this.#stepBudget = options.stepBudget ?? DEFAULT_STEP_BUDGET;
  }

  #read64(address: bigint | number): bigint {
    const bytes = this.#memory.read(Number(address), 8);
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(0, true);
  }

  #write64(address: bigint | number, value: bigint): void {
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setBigUint64(0, value & WORD_MASK, true);
    this.#memory.write(Number(address), bytes);
  }

  /** `longjmp(context, value)`: restore the saved registers and stack, return `value` (or 1). */
  #longjmp(context: number, value: bigint): bigint {
    this.#x19 = this.#read64(context + JMPBUF.x19);
    this.#x29 = this.#read64(context + JMPBUF.x29);
    this.#x30 = this.#read64(context + JMPBUF.x30);
    this.#sp = this.#read64(context + JMPBUF.sp);
    this.#x[0] = (value & WORD_MASK) === 0n ? 1n : value & WORD_MASK;
    return this.#x[0]!;
  }

  /**
   * Enter `entryContext` as `longjmp(entryContext, value)` would and run until
   * the program hands control back through the resume context or exits.
   */
  async run(entryContext: number, value: bigint): Promise<RopOutcome> {
    const g = this.#gadgets;
    this.#longjmp(entryContext, value);
    let pc = Number(this.#x30);
    for (let steps = 1; steps <= this.#stepBudget; steps++) {
      if (pc === g.multipop) {
        for (let index = 0; index < 8; index++) this.#x[index] = this.#read64(this.#sp + BigInt(index * 8));
        this.#x29 = this.#read64(this.#sp + 0x40n);
        this.#x30 = this.#read64(this.#sp + 0x48n);
        this.#sp += 0x50n;
        pc = Number(this.#x30);
        continue;
      }
      if (pc === g.brX6) {
        this.#x30 = this.#read64(this.#sp);
        this.#x19 = this.#read64(this.#sp + 8n);
        this.#sp += 0x10n;
        pc = Number(this.#x[6]);
        continue;
      }
      if (pc === g.storeResult || pc === g.storeResultPair) {
        this.#write64(this.#x19, this.#x[0]!);
        if (pc === g.storeResultPair) this.#write64(this.#x19 + 8n, this.#x[1]!);
        this.#x30 = this.#read64(this.#sp);
        this.#x19 = this.#read64(this.#sp + 8n);
        this.#sp += 0x10n;
        pc = Number(this.#x30);
        continue;
      }
      if (pc === g.threadExit) return { kind: "exited", value: this.#x[0]!, steps };
      if (pc === g.longjmp) {
        const context = Number(this.#x[0]);
        const jumpValue = this.#x[1]!;
        if (context === this.#resumeContext) {
          return { kind: "returned", value: (jumpValue & WORD_MASK) === 0n ? 1n : jumpValue & WORD_MASK, steps };
        }
        this.#longjmp(context, jumpValue);
        pc = Number(this.#x30);
        continue;
      }
      const returned = this.#call(pc, [this.#x[0]!, this.#x[1]!, this.#x[2]!, this.#x[3]!, this.#x[4]!, this.#x[5]!, this.#x[6]!, this.#x[7]!]);
      this.#x[0] = (typeof returned === "bigint" ? returned : await returned) & WORD_MASK;
      pc = Number(this.#x30);
    }
    throw new Error(`ROP frame ran ${this.#stepBudget} gadget steps without returning through the resume context or exiting`);
  }
}
