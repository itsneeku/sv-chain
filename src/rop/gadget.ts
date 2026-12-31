/**
 * Checks a gadget's assumed shape against its Ghidra-verified instruction
 * bytes (e.g. `@sv-chain/violet`'s `GADGET_BYTES`), instead of only commenting
 * what the chain assumes it does. Addresses get reused for more than one
 * implicit purpose across this project's chains — `MAIN_G_ENTRY` is both a
 * generic 4-word frame setter and, elsewhere, the gadget that zeroes x2 ahead
 * of a Socket call. If such a constant were silently repointed, a chain built
 * on the old assumption would misbehave with no sign except a wrong byte on
 * the wire. This turns that into a thrown error at build time.
 */

export class GadgetError extends Error {}

/**
 * Throws unless `catalogue[address]` is a known entry whose bytes start with
 * `expectedHex` (case-insensitive). `expectedHex` only needs to cover the
 * instructions a chain actually depends on -- a gadget's full byte string may
 * be longer (e.g. a shared epilogue the chain never relies on).
 */
export function assertGadgetBytes(
  address: number,
  expectedHex: string,
  catalogue: Readonly<Record<number, string>>,
  label = `gadget 0x${address.toString(16)}`,
): void {
  const actual = catalogue[address];
  if (actual === undefined) {
    throw new GadgetError(`${label}: no verified bytes for 0x${address.toString(16)} in the catalogue`);
  }
  if (!actual.toLowerCase().startsWith(expectedHex.toLowerCase())) {
    throw new GadgetError(`${label}: bytes ${actual} at 0x${address.toString(16)} do not match the expected shape ${expectedHex}`);
  }
}
