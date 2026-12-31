// The gadget interpreter is checked against frames the frozen engine built,
// never against frames this test writes: `shared/frames.cjs`'s `build` is the
// same function the live worker frames come from, so a layout change there
// shows up here as a failing run rather than as a mock that quietly agrees
// with itself.
import { createRequire } from "node:module";
import assert from "node:assert/strict";
import test from "node:test";
import { ArenaMemory } from "../../src/serve/index.ts";
import { MAIN_G_BR_X6, MAIN_G_STORE_X0_X19, MAIN_G_STP_X0_X1 } from "../../src/violet/index.ts";
import { isRopContext, RopMachine, type RopGadgets } from "../../src/engine/rop-machine.ts";

const engineRequire = createRequire(new URL("../../ns2jb/engine/", import.meta.url).pathname);
const frames = engineRequire("./shared/frames.cjs") as {
  build: (
    base: number,
    sdk: number,
    main: number,
    calls: ReadonlyArray<{ function: number; args: readonly (number | bigint)[] }>,
    code: Record<string, { offset: number }>,
  ) => { frame: Buffer; proof: { resultOffsets: number[]; stackOffset: number } };
};
const code = (engineRequire("./switch2/app/thread-code.json") as { functions: Record<string, { offset: number }> }).functions;

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;
const BASE = 0x2000100000;
const RESUME = P + 0xeff00;

const gadgets: RopGadgets = {
  multipop: SDK + code["multipop"]!.offset,
  brX6: MAIN + MAIN_G_BR_X6,
  storeResult: MAIN + MAIN_G_STORE_X0_X19,
  storeResultPair: MAIN + MAIN_G_STP_X0_X1,
  longjmp: SDK + code["longjmp"]!.offset,
  threadExit: SDK + code["exit"]!.offset,
};

/** identity64 (`ret`) and store64 (`str x1,[x0]; ret`) — the two primitives these frames call. */
function dispatch(memory: ArenaMemory): (fn: number, args: readonly bigint[]) => bigint {
  return (fn, args) => {
    if (fn === SDK + code["identity64"]!.offset) return args[0]!;
    if (fn === SDK + code["store64"]!.offset) {
      const word = new Uint8Array(8);
      new DataView(word.buffer).setBigUint64(0, args[1]!, true);
      memory.write(Number(args[0]), word);
      return args[0]!;
    }
    throw new Error(`test dispatch has no model for 0x${fn.toString(16)}`);
  };
}

function loaded(frame: Buffer): ArenaMemory {
  const memory = new ArenaMemory({ P, sdkBase: SDK, mainBase: MAIN });
  memory.write(BASE, new Uint8Array(frame));
  return memory;
}

function read64(memory: ArenaMemory, address: number): bigint {
  const bytes = memory.read(address, 8);
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(0, true);
}

test("a linear frame the engine built runs every call in order and ends in exit with the last result", async () => {
  const target = BASE + 0x1000;
  const stored = 0x53a6e17c0d5f1234n; // wider than a double: a 64-bit path that loses precision fails here
  const built = frames.build(
    BASE,
    SDK,
    MAIN,
    [
      { function: SDK + code["store64"]!.offset, args: [target, stored, 0, 0] },
      { function: SDK + code["identity64"]!.offset, args: [0x123456789abcdef0n, 0, 0, 0] },
    ],
    code,
  );
  const memory = loaded(built.frame);
  const entry = BASE + 0x1500; // a control context of our own, pointing at the frame's own stack
  memory.write(entry + 0x58, new Uint8Array(8).fill(0));
  const buffer = new Uint8Array(0x70);
  new DataView(buffer.buffer).setBigUint64(0x58, BigInt(gadgets.multipop), true);
  new DataView(buffer.buffer).setBigUint64(0x68, BigInt(BASE + built.proof.stackOffset), true);
  memory.write(entry, buffer);
  assert.equal(isRopContext(memory, entry, gadgets), true);

  const machine = new RopMachine({ memory, gadgets, call: dispatch(memory), resumeContext: RESUME });
  const outcome = await machine.run(entry, 1n);

  assert.equal(outcome.kind, "exited");
  assert.equal(outcome.value, 0x123456789abcdef0n, "the thread exits with the last call's x0");
  assert.equal(read64(memory, target), stored, "store64's 64-bit value reached memory intact");
  assert.equal(read64(memory, BASE + built.proof.resultOffsets[0]!), BigInt(target), "store64 returns its destination");
  assert.equal(read64(memory, BASE + built.proof.resultOffsets[1]!), 0x123456789abcdef0n);
});

test("a frame that longjmps to the resume context hands back that value instead of running on", async () => {
  const built = frames.build(BASE, SDK, MAIN, [{ function: SDK + code["longjmp"]!.offset, args: [RESUME, 0x4321, 0, 0] }, { function: SDK + code["identity64"]!.offset, args: [0xdead, 0, 0, 0] }], code);
  const memory = loaded(built.frame);
  const entry = BASE + 0x1500;
  const buffer = new Uint8Array(0x70);
  new DataView(buffer.buffer).setBigUint64(0x58, BigInt(gadgets.multipop), true);
  new DataView(buffer.buffer).setBigUint64(0x68, BigInt(BASE + built.proof.stackOffset), true);
  memory.write(entry, buffer);

  const machine = new RopMachine({ memory, gadgets, call: dispatch(memory), resumeContext: RESUME });
  const outcome = await machine.run(entry, 1n);

  assert.equal(outcome.kind, "returned");
  assert.equal(outcome.value, 0x4321n);
  // The second call is past the longjmp and must never have run.
  assert.equal(read64(memory, BASE + built.proof.resultOffsets[1]!), 0xfedcba9876543210n, "the frame's sentinel is untouched");
});

test("a call the dispatch does not model stops the frame instead of returning a value", async () => {
  const built = frames.build(BASE, SDK, MAIN, [{ function: SDK + 0x111111, args: [0, 0, 0, 0] }], code);
  const memory = loaded(built.frame);
  const entry = BASE + 0x1500;
  const buffer = new Uint8Array(0x70);
  new DataView(buffer.buffer).setBigUint64(0x58, BigInt(gadgets.multipop), true);
  new DataView(buffer.buffer).setBigUint64(0x68, BigInt(BASE + built.proof.stackOffset), true);
  memory.write(entry, buffer);

  const machine = new RopMachine({ memory, gadgets, call: dispatch(memory), resumeContext: RESUME });
  await assert.rejects(() => machine.run(entry, 1n), /no model for 0x7100711111/);
});

test("a frame whose context never leaves its own block stops at the step budget", async () => {
  // A context that pivots straight back to itself: no exit, no resume.
  const entry = BASE + 0x1500;
  const stack = BASE + 0x2000;
  const context = new Uint8Array(0x70);
  new DataView(context.buffer).setBigUint64(0x58, BigInt(gadgets.multipop), true);
  new DataView(context.buffer).setBigUint64(0x68, BigInt(stack), true);
  const memory = new ArenaMemory({ P, sdkBase: SDK, mainBase: MAIN });
  memory.write(entry, context);
  const step = new Uint8Array(0x70);
  const view = new DataView(step.buffer);
  view.setBigUint64(0x00, BigInt(entry), true); // x0 = the context to jump back to
  view.setBigUint64(0x08, 1n, true);
  view.setBigUint64(0x30, BigInt(gadgets.longjmp), true);
  view.setBigUint64(0x48, BigInt(gadgets.brX6), true);
  view.setBigUint64(0x50, BigInt(gadgets.storeResult), true);
  view.setBigUint64(0x58, BigInt(BASE + 0x3000), true);
  memory.write(stack, step);

  const machine = new RopMachine({ memory, gadgets, call: dispatch(memory), resumeContext: RESUME, stepBudget: 512 });
  await assert.rejects(() => machine.run(entry, 1n), /512 gadget steps/);
});
