// Greeting (128 B, synthesized on PC; the console never sends one).
import { GREETING_GOT_OFFSET_FROM_MAIN } from "./constants.ts";
import { SDK_MEMMOVE_VA } from "../violet/index.ts";
import { packWordsLE } from "./bytes.ts";
import {
  ARENA_SIZE,
  GREETING_MAGIC,
  GREETING_SDK_CRC32,
  PLATFORM,
  PROTOCOL,
  RESUME_CTX_BYTES,
  RESUME_CTX_OFF,
  SCRATCH_BYTES,
  VIOLET_RESUME_MAGIC,
} from "./constants.ts";

export interface GreetingAddresses {
  /** Arena base P ("scratch" in connection.cjs's parseHello). */
  readonly scratch: number;
  readonly main: number;
  readonly sdk: number;
  /** Defaults to PROTOCOL (2); any other value is rejected. */
  readonly protocol?: number;
  /** Defaults to GREETING_SDK_CRC32; any other value is rejected. */
  readonly sdkCrc32?: number;
}

const SAFE_WORD_MAX = 2 ** 53 - 1;

/**
 * Return the 128-byte protocol-2 hello parsed by connection.cjs's parseHello.
 *
 * `scratchBytes` is fixed 0x80000; `got` = main + 0x46c9a10; `memmove` =
 * sdk + 0x581f18; `backing` = P; `controller` = sdk; `sdkCrc32` =
 * 4191017850. Validated with the same rules parseHello uses.
 */
export function buildGreeting(addresses: GreetingAddresses): Uint8Array {
  const { scratch, main, sdk } = addresses;
  const protocol = addresses.protocol ?? PROTOCOL;
  if (protocol !== PROTOCOL) {
    throw new RangeError(`greeting protocol must be ${PROTOCOL}, got ${protocol}`);
  }
  const got = main + GREETING_GOT_OFFSET_FROM_MAIN;
  const memmove = sdk + SDK_MEMMOVE_VA;
  const backing = scratch;
  const controller = sdk;
  const sdkCrc32 = addresses.sdkCrc32 ?? GREETING_SDK_CRC32;
  if (sdkCrc32 !== GREETING_SDK_CRC32) {
    throw new RangeError(`greeting sdkCrc32 must be ${GREETING_SDK_CRC32}, got ${sdkCrc32}`);
  }
  // parseHello validation rules (connection.cjs:72-96).
  for (const [name, address] of Object.entries({ scratch, main, sdk, got, memmove, backing, controller })) {
    if (address < 0x1000 || address >= 2 ** 39 || address % 8 !== 0) {
      throw new RangeError(`invalid greeting address ${name}=0x${address.toString(16)}`);
    }
  }
  if (scratch % 16 !== 0) {
    throw new RangeError(`greeting scratch must be 16-aligned: 0x${scratch.toString(16)}`);
  }
  if (main % 4096 !== 0 || sdk % 4096 !== 0) {
    throw new RangeError(`greeting main/sdk must be page-aligned: 0x${main.toString(16)}/0x${sdk.toString(16)}`);
  }
  if (scratch + SCRATCH_BYTES >= 2 ** 39) {
    throw new RangeError("greeting scratch range out of bounds");
  }
  if (RESUME_CTX_OFF % 16 !== 0 || RESUME_CTX_OFF <= SCRATCH_BYTES || RESUME_CTX_OFF + RESUME_CTX_BYTES > ARENA_SIZE) {
    throw new RangeError("invalid resident-VM resume context offset");
  }
  const words = [
    GREETING_MAGIC,
    protocol,
    PLATFORM,
    scratch,
    SCRATCH_BYTES,
    main,
    sdk,
    got,
    memmove,
    backing,
    controller,
    VIOLET_RESUME_MAGIC,
    RESUME_CTX_OFF,
    0,
    0,
    GREETING_SDK_CRC32,
  ];
  if (words.some((w) => w > SAFE_WORD_MAX)) {
    throw new RangeError("greeting word exceeds Number.MAX_SAFE_INTEGER");
  }
  return packWordsLE(words);
}
