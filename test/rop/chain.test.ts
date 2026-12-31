import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Base, Chain, ChainError } from '../../src/rop/chain.ts';

test('Base.at never lets a bare literal stand in for an address', () => {
  const main = new Base('main', 0x80400000n);
  assert.equal(main.at(0x1f5804), 0x80400000n + 0x1f5804n);
  assert.equal(main.at(0n), main.address);
  assert.throws(() => main.at(-1), ChainError);
  assert.throws(() => new Base('main', -1n), ChainError);
});

test('emit requires one label per word', () => {
  const chain = new Chain();
  assert.throws(() => chain.emit([1n, 2n], ['only one label']), ChainError);
});

test('emit records words, masks to 64 bits, and keeps labels for each word', () => {
  const chain = new Chain();
  const base = chain.emit([0x1f5804n, 0xffffffffffffffffn + 1n], ['next', 'overflowed']);
  assert.equal(base, 0);
  assert.equal(chain.words[0], 0x1f5804n);
  assert.equal(chain.words[1], 0n); // 2**64 masked to 0
  assert.equal(chain.annotations[1]?.label, 'overflowed');
  assert.throws(() => chain.emit([-1n], ['negative']), ChainError);
});

test('patch overwrites a word in place and keeps its label', () => {
  const chain = new Chain();
  chain.emit([0n, 0n], ['placeholder', 'spare']);
  chain.patch(0, 0x6ca910n);
  assert.equal(chain.words[0], 0x6ca910n);
  assert.equal(chain.annotations[0]?.label, 'placeholder');
  assert.throws(() => chain.patch(5, 1n), ChainError);
});

test('assertWordCount/assertMaxWords catch a layout drift immediately', () => {
  const chain = new Chain();
  chain.emit([1n, 2n, 3n], ['a', 'b', 'c']);
  chain.assertWordCount(3);
  assert.throws(() => chain.assertWordCount(4), ChainError);
  chain.assertMaxWords(3);
  assert.throws(() => chain.assertMaxWords(2), ChainError);
});

test('toBytes serializes little-endian 8-byte words in order', () => {
  const chain = new Chain();
  chain.emit([0x0102030405060708n, 0n], ['w0', 'w1']);
  const bytes = chain.toBytes();
  assert.equal(bytes.length, 16);
  assert.deepEqual(Array.from(bytes.slice(0, 8)), [8, 7, 6, 5, 4, 3, 2, 1]);
  assert.deepEqual(Array.from(bytes.slice(8, 16)), [0, 0, 0, 0, 0, 0, 0, 0]);
});

test('format lists every word with its byte offset and label', () => {
  const chain = new Chain();
  chain.emit([0x6ca910n, 0xcn], ['next', 'x19']);
  const text = chain.format(0x244);
  assert.match(text, /word   0/);
  assert.match(text, /\+0x244/);
  assert.match(text, /0x0+6ca910/i);
  assert.match(text, /next/);
});
