// CREDIT flow control, driven through `Esp32Link` against a `FakeBoard` that models the board's
// 16 KB RX ring and its credit accounting. The whole point of the feature is the burst the identity
// records and the ladder uploads hand the board, so these drive exactly that shape: a burst far
// larger than the window.
//
// None of this has run on a board. It proves the host paces itself the way pokeldn's `_write_loop`
// does, against a model of the firmware's `wire.c` — not that a real board keeps up.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Esp32Link } from '../../src/radio/esp32-link.ts';
import { CMD_ETH_TX } from '../../src/radio/esp32-protocol.ts';
import { FakeBoard } from './esp32-fake-board.ts';

function payload(length: number, fill: number): Uint8Array {
  return new Uint8Array(length).fill(fill);
}

test('flow control paces a burst so the board ring never overflows and nothing is dropped', async () => {
  // ~30 KB across 50 frames, far over both the 8 KB window and the 16 KB ring.
  const board = new FakeBoard({ flowControl: true, ringBytes: 16384, drainPerTick: 2048 });
  const link = await Esp32Link.open(board, { helloTimeoutMs: 20 });
  try {
    await Promise.all(Array.from({ length: 50 }, (_, i) => link.send(CMD_ETH_TX, payload(600, i & 0xff))));
    assert.equal(board.droppedBytes, 0, 'in-flight stayed under the ring, so the board lost nothing');
    assert.equal(board.commandsOf(CMD_ETH_TX).length, 50, 'every frame in the burst reached the board');
  } finally {
    await link.close();
  }
});

test('without flow control the same burst overruns the ring and loses frames', async () => {
  // Credits off: the board gives no back-pressure, so the host writes the whole burst at once and
  // the ring drops what will not fit — the exact failure the feature exists to prevent.
  const board = new FakeBoard({ ringBytes: 16384 });
  const link = await Esp32Link.open(board, { helloTimeoutMs: 20 });
  try {
    await Promise.all(Array.from({ length: 50 }, (_, i) => link.send(CMD_ETH_TX, payload(600, i & 0xff))));
    assert.ok(board.droppedBytes > 0, 'an unthrottled burst overflowed the ring');
    assert.ok(board.commandsOf(CMD_ETH_TX).length < 50, 'and the board never saw the frames it dropped');
  } finally {
    await link.close();
  }
});

test('a board that credits then wedges is resynced past, not waited on forever', async () => {
  // The board drains 4 KB, then its Wi-Fi queue sticks: it only repeats its last count. Those bytes
  // are lost on the line, and without a resync they would hold the window shut for good.
  const board = new FakeBoard({ flowControl: true, ringBytes: 0, drainPerTick: 1024, creditStallAfter: 4096 });
  const link = await Esp32Link.open(board, { helloTimeoutMs: 20 });
  try {
    await Promise.all(Array.from({ length: 20 }, (_, i) => link.send(CMD_ETH_TX, payload(1200, i & 0xff))));
    assert.ok(link.flowResyncs >= 1, 'the host wrote off the uncounted bytes rather than wedging');
    assert.equal(board.commandsOf(CMD_ETH_TX).length, 20, 'and every frame still went out');
  } finally {
    await link.close();
  }
});
