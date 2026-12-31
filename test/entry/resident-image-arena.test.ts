// This is the one invariant that has bitten the project twice: WAIT must be
// the lowest resident
// chain, with its deep-Recv headroom directly beneath it, or WAIT's blocking
// Recv corrupts RESTORE/SETUP and the worker crashes on the SECOND request
// (the loop-serve iteration-2 signature). This test proves the CURRENT,
// live-proven layout (from @sv-chain/serve's own constants) passes, and that the
// EXACT historical broken layout the reviews caught -- reproduced here with
// its own numbers, not a strawman -- is rejected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Arena, ArenaError } from '../../src/rop/index.ts';
import { declareResidentImageArena } from '../../src/entry/resident-image-arena.ts';

const ARENA_BASE = 0x1300000000n; // an arbitrary malloc'd P

test('the current @sv-chain/serve resident-image layout passes: WAIT lowest, headroom clear', () => {
  assert.doesNotThrow(() => declareResidentImageArena(ARENA_BASE));
});

test('shrinking the headroom past what the live layout actually has still passes down to the floor', () => {
  // RESIDENT_BASE_OFF..WAIT_CHAIN_OFF is exactly RESIDENT_FRAME_HEADROOM (32 KiB):
  // the full declared headroom is itself the floor-to-WAIT gap, so anything
  // up to that exact amount is still inside clear space.
  assert.doesNotThrow(() => declareResidentImageArena(ARENA_BASE, { waitRecvHeadroomBytes: 0x8000 }));
});

test('demanding more headroom than the arena floor allows is rejected', () => {
  assert.throws(() => declareResidentImageArena(ARENA_BASE, { waitRecvHeadroomBytes: 0x8001 }), ArenaError);
});

test('the historical broken layout is rejected', () => {
  // SETUP(0xF4000) < RESTORE(0xF4400) < WAIT(0xF4D00); 16 KiB headroom placed
  // below SETUP (0xF0000..0xF4000) -- the wrong chain. WAIT's Recv enters at
  // sp≈0xF4D90 (WAIT_CHAIN_OFF + 0x90), leaving only ~0x8C0 (2240 B) of clear
  // space above RESTORE's top (0xF4400 + 26*8 = 0xF44D0) before it would reach
  // RESTORE -- exactly the numbers both independent reviews converged on.
  const SETUP_CHAIN_OFF = 0xf4000;
  const SETUP_CHAIN_WORDS = 50;
  const RESTORE_CHAIN_OFF = 0xf4400;
  const RESTORE_CHAIN_WORDS = 26;
  const WAIT_CHAIN_OFF = 0xf4d00;
  const WAIT_CHAIN_WORDS = 38;
  const WRONG_HEADROOM_FLOOR = 0xf0000; // 16 KiB below SETUP, not WAIT
  const WAIT_RECV_HEADROOM = 0x8c0; // the gap the reviews measured above RESTORE's top

  const arena = new Arena();
  const at = (offset: number) => ARENA_BASE + BigInt(offset);
  const wait = arena.declare({ name: 'wait_chain', start: at(WAIT_CHAIN_OFF), size: WAIT_CHAIN_WORDS * 8 });
  arena.declare({ name: 'setup_chain', start: at(SETUP_CHAIN_OFF), size: SETUP_CHAIN_WORDS * 8 });
  arena.declare({ name: 'restore_chain', start: at(RESTORE_CHAIN_OFF), size: RESTORE_CHAIN_WORDS * 8 });
  arena.declareDeepCall({ region: wait, headroomBytes: WAIT_RECV_HEADROOM, floor: at(WRONG_HEADROOM_FLOOR) });

  // The headroom math alone (0x8c0 below 0xf4d00 = 0xf4440, still >= the
  // 0xf0000 floor) would wrongly pass; the actual bug is that WAIT's headroom
  // reaches INTO restore_chain's declared region (0xf4400..0xf44d0), which
  // Arena.verify() catches regardless of the floor.
  assert.throws(() => arena.verify(), ArenaError);
});
