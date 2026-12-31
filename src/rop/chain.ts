/**
 * A ROP chain is its own stack: the dispatcher's `ret` hands control to the
 * first gadget with `sp` already pointing at this chain's word 0, and every
 * gadget after that consumes words off the top exactly like a real callee
 * popping its frame. That single fact is also the project's most expensive
 * lesson — the loop-serve iteration-2 crash and the WAIT/RESTORE layout bug:
 * a real callee invoked mid-chain
 * pushes its own frame BELOW the chain's current `sp`, so it can stomp chain
 * words the chain has not consumed yet -- or, for a chain that gets re-entered
 * (a resident loop), words a LATER pass still needs.
 *
 * `Chain` makes the data half of that bug class checkable: every word is
 * labelled, sizes are asserted rather than eyeballed, and nothing here lets a
 * bare hex literal stand in for an address (see `Base`). The placement half
 * (which arena region may safely sit under which chain) is `Arena`'s job.
 */

export class ChainError extends Error {}

export interface Annotation {
  /** Index into `Chain.words`, 0 at the chain's first word. */
  readonly word: number;
  readonly value: bigint;
  readonly label: string;
}

const U64_MASK = (1n << 64n) - 1n;

function toWord(v: bigint | number): bigint {
  const b = typeof v === 'number' ? BigInt(v) : v;
  if (b < 0n) throw new ChainError(`chain word must be non-negative, got ${b}`);
  return b & U64_MASK;
}

/**
 * Ties an address to where it came from, instead of a bare hex literal.
 * `zone` is a name such as `"main"`, `"sdk"` or an arena's own base -- the
 * thing every gadget/data address in a chain must be relative to. Addresses
 * in this project come only from `@sv-chain/violet`'s offset constants; `Base`
 * is how a chain turns one of those *offsets* into a runtime address without
 * ever re-deriving or restating the number by hand.
 */
export class Base {
  readonly zone: string;
  readonly address: bigint;

  constructor(zone: string, address: bigint) {
    if (address < 0n) throw new ChainError(`${zone} base must be non-negative, got ${address}`);
    this.zone = zone;
    this.address = address;
  }

  at(offset: number | bigint): bigint {
    const off = typeof offset === 'number' ? BigInt(offset) : offset;
    if (off < 0n) throw new ChainError(`${this.zone}: offset must be non-negative, got ${off}`);
    return this.address + off;
  }
}

/**
 * Appends gadget stack frames in execution order.
 *
 * Word 0 of a frame is never a gadget's own address -- the gadget address
 * goes in the previous frame's "next" slot (or the chain's saved LR, for the
 * very first gadget). `emit` takes plain words with one label per word, so
 * "this is the next PC" / "this is a spare word a callee will clobber" is
 * part of the chain itself, not a comment that can drift from the bytes.
 */
export class Chain {
  readonly words: bigint[] = [];
  readonly annotations: Annotation[] = [];

  /** Appends one frame. `values[i]` lands at word `words.length + i`. */
  emit(values: readonly (bigint | number)[], labels: readonly string[]): number {
    if (values.length !== labels.length) {
      throw new ChainError(
        `emit: ${values.length} values but ${labels.length} labels -- every chain word needs its own label`,
      );
    }
    const base = this.words.length;
    for (let i = 0; i < values.length; i++) {
      const word = toWord(values[i]!);
      this.words.push(word);
      this.annotations.push({ word: base + i, value: word, label: labels[i]! });
    }
    return base;
  }

  /**
   * Overwrites an already-emitted word, keeping its label. For a forward
   * reference whose value depends on the chain's own final length (e.g. "my
   * own word count, so a later gadget can compute where I started").
   */
  patch(index: number, value: bigint | number): void {
    if (index < 0 || index >= this.words.length) {
      throw new ChainError(`patch: word ${index} does not exist (chain has ${this.words.length} words)`);
    }
    const word = toWord(value);
    this.words[index] = word;
    this.annotations[index] = { word: index, value: word, label: this.annotations[index]!.label };
  }

  get wordCount(): number {
    return this.words.length;
  }

  get byteLength(): number {
    return this.words.length * 8;
  }

  /** Throws unless the chain is exactly `expected` words. */
  assertWordCount(expected: number): void {
    if (this.words.length !== expected) {
      throw new ChainError(`chain is ${this.words.length} words, expected exactly ${expected}`);
    }
  }

  /** Throws if the chain is over `max` words (an ACK body's fixed ceiling). */
  assertMaxWords(max: number): void {
    if (this.words.length > max) {
      throw new ChainError(`chain is ${this.words.length} words, over the ${max}-word ceiling`);
    }
  }

  /** Little-endian 8-byte words, in order. */
  toBytes(): Uint8Array {
    const out = new Uint8Array(this.words.length * 8);
    const view = new DataView(out.buffer);
    for (let i = 0; i < this.words.length; i++) view.setBigUint64(i * 8, this.words[i]!, true);
    return out;
  }

  /** One line per word: index, byte offset from `chain0`, value, label. */
  format(chain0 = 0): string {
    return this.annotations
      .map((a) => `  word ${a.word.toString().padStart(3)}  +0x${(chain0 + 8 * a.word).toString(16)}  ` +
        `0x${a.value.toString(16).padStart(16, '0')}  ${a.label}`)
      .join('\n');
  }
}
