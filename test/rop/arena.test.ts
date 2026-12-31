import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Arena, ArenaError } from '../../src/rop/arena.ts';

test('declare rejects a region that overlaps one already declared', () => {
  const arena = new Arena();
  arena.declare({ name: 'fd_slot', start: 0x80n, size: 8 });
  assert.throws(
    () => arena.declare({ name: 'overlapping', start: 0x84n, size: 8 }),
    ArenaError,
  );
  // Adjacent (non-overlapping) regions are fine.
  arena.declare({ name: 'sockaddr', start: 0x100n, size: 16 });
  assert.equal(arena.list().length, 2);
});

test('declare rejects a non-positive size', () => {
  const arena = new Arena();
  assert.throws(() => arena.declare({ name: 'empty', start: 0n, size: 0 }), ArenaError);
});

test('verify passes when a deep call\'s headroom is clear of every other region', () => {
  // Mirrors the WAIT chain placement rule: the chain that makes a
  // deep blocking call sits at the lowest address, with headroom below it
  // reaching down to the arena floor, and every other region sits above it.
  const arena = new Arena();
  const wait = arena.declare({ name: 'wait_chain', start: 0x40000n, size: 38 * 8 });
  arena.declare({ name: 'setup_chain', start: 0x50000n, size: 50 * 8 });
  arena.declare({ name: 'fd_slot', start: 0x80n, size: 8 });
  arena.declareDeepCall({ region: wait, headroomBytes: 0x4000, floor: 0x1000n });
  assert.doesNotThrow(() => arena.verify());
});

test('verify catches a deep call whose headroom reaches another region', () => {
  // The literal shape of the loop-serve iteration-2 crash: a chain placed too
  // close above another chain/data region, so a real callee's frame (Recv,
  // SendTo) lands on words the other region still needs.
  const arena = new Arena();
  const recvPark = arena.declare({ name: 'recv_park_chain', start: 0x2000n, size: 78 * 8 });
  arena.declare({ name: 'low_data', start: 0x100n, size: 0x8b0 });
  arena.declareDeepCall({ region: recvPark, headroomBytes: 0x2000, floor: 0n });
  assert.throws(() => arena.verify(), ArenaError);
});

test('verify catches a deep call whose headroom reaches below the arena floor', () => {
  const arena = new Arena();
  const chain = arena.declare({ name: 'chain', start: 0x1000n, size: 16 });
  arena.declareDeepCall({ region: chain, headroomBytes: 0x2000, floor: 0n });
  assert.throws(() => arena.verify(), ArenaError);
});
