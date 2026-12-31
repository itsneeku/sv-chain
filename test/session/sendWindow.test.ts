// The console's own release rule (`0x74f0ec`), as `reliable5.SendWindow` implements it.
// Getting this wrong does not throw — it silently strands a record, which on screen
// is "no player appears". So the hostile cases are the point.
import test from 'node:test';
import assert from 'node:assert/strict';
import { SendWindow } from '../../src/session/sendWindow.ts';

const STREAM = '129:1';
const body = (n: number): Uint8Array => new Uint8Array([n]);

function windowOf(ids: readonly number[], resendMs = 4000): SendWindow {
  const w = new SendWindow(resendMs);
  for (const id of ids) w.sent(STREAM, id, body(id), 1000);
  return w;
}

test('an ack id of 0 releases nothing, however full the mask', { timeout: 5000 }, () => {
  const w = windowOf([1, 2, 3]);
  assert.deepEqual(w.acked(STREAM, 0, new Uint8Array(16).fill(0xff)), []);
  assert.equal(w.lowest(STREAM, 99), 1);
});

test('everything below the ack id goes; the id itself stays unless its mask bit is set', { timeout: 5000 }, () => {
  const w = windowOf([1, 2, 3, 4, 5]);
  assert.deepEqual(w.acked(STREAM, 3), [1, 2]);
  assert.equal(w.lowest(STREAM, 99), 3, 'id 3 is not released by an ack of 3');
});

test('a mask bit releases an id above the ack id, leaving the gap behind', { timeout: 5000 }, () => {
  // bit 0 is ackId+1, so an ack of 3 with bit 1 set releases 5 and leaves 3 and 4.
  const mask = new Uint8Array(16);
  mask[0] = 0b10;
  const w = windowOf([3, 4, 5]);
  assert.deepEqual(w.acked(STREAM, 3, mask), [5]);
  assert.equal(w.lowest(STREAM, 99), 3, 'the hole at 3 is what a joiner must keep declaring');
});

test('lowest reports the oldest unacknowledged record, not the next id we would send', { timeout: 5000 }, () => {
  const w = windowOf([1, 2, 3]);
  assert.equal(w.lowest(STREAM, 47), 1);
  w.acked(STREAM, 3);
  assert.equal(w.lowest(STREAM, 47), 3);
  w.acked(STREAM, 4);
  assert.equal(w.lowest(STREAM, 47), 47, 'empty window falls back to the caller\'s next id');
});

test('a resend keeps its sequence id and restarts its clock', { timeout: 5000 }, () => {
  const w = windowOf([7]);
  assert.deepEqual(w.due(5200).map((d) => d.sequenceId), [7]);
  w.sent(STREAM, 7, body(7), 5200);
  assert.deepEqual(w.due(5300), [], 'just resent, not due again');
  assert.deepEqual(w.due(9300).map((d) => d.sequenceId), [7]);
});

test('nothing is due before the interval, and the body sent again is the body sent first', { timeout: 5000 }, () => {
  const w = windowOf([2]);
  assert.deepEqual(w.due(3000), []);
  const [due] = w.due(5000);
  assert.deepEqual(due?.body, body(2));
});

test('one stream\'s ack leaves another stream alone', { timeout: 5000 }, () => {
  const w = new SendWindow(4000);
  w.sent(STREAM, 1, body(1), 0);
  w.sent('128:0', 1, body(9), 0);
  assert.deepEqual(w.acked(STREAM, 2), [1]);
  assert.equal(w.lowest('128:0', 99), 1);
  assert.ok(w.hasPending);
});
