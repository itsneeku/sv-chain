import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AsyncQueue } from '../../src/radio/async-queue.ts';

test('items pushed before iteration starts are not lost', async () => {
  const q = new AsyncQueue<number>();
  q.push(1);
  q.push(2);
  q.close();
  const seen: number[] = [];
  for await (const item of q) seen.push(item);
  assert.deepEqual(seen, [1, 2]);
});

test('a consumer waiting on an empty queue receives items as they are pushed', async () => {
  const q = new AsyncQueue<string>();
  const seen: string[] = [];
  const done = (async () => {
    for await (const item of q) seen.push(item);
  })();

  await new Promise((r) => setTimeout(r, 5));
  q.push('a');
  q.push('b');
  q.close();
  await done;
  assert.deepEqual(seen, ['a', 'b']);
});

test('close() ends iteration even with nothing pushed (Station.frames: "ends when the station closes")', async () => {
  const q = new AsyncQueue<number>();
  q.close();
  const seen: number[] = [];
  for await (const item of q) seen.push(item);
  assert.deepEqual(seen, []);
});
