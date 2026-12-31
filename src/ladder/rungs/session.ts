/**
 * Rung 2 — session: connect, verify the owned 51 MiB region's shape, a
 * write/readOwned round-trip, then `sessionCleanupCheck`. The 51 MiB size,
 * the round-trip size and offset are the numbers proven on hardware, not
 * invented here.
 */
import { withSession, sessionCleanupCheck, type SessionHandle } from "../with-session.ts";
import type { RungContext, RungResult } from "../types.ts";

/** A write this size goes out as loader-B chunks, which the offline `MockConsole` decodes as well, so this is the size both paths run. */
export const SESSION_ROUNDTRIP_BYTES_DEFAULT = 0x40000;
const ROUNDTRIP_OFFSET = 0x100000;

function makePattern(bytes: number): Buffer {
  const buffer = Buffer.alloc(bytes);
  for (let index = 0; index < bytes; index++) buffer[index] = (index * 31 + 7) & 0xff;
  return buffer;
}

export async function runSession(ctx: RungContext): Promise<RungResult> {
  const roundtripBytes = ctx.sessionRoundtripBytes ?? SESSION_ROUNDTRIP_BYTES_DEFAULT;
  return withSession(
    ctx,
    "session",
    async (s: SessionHandle, _live, detail) => {
      const base = s.base;
      if (!(Number.isSafeInteger(base) && base > 0 && base % 4096 === 0)) throw new Error(`session allocation is not 4096-aligned: ${base}`);
      if (!s.memoryCapability) throw new Error("session has no owned memory capability");

      const region = await (s.rpc["query"] as (address: number) => Promise<{ result: number; type: number; permissions: number; attributes: number; address: number; size: number }>)(base);
      detail["region"] = region;
      if (region.result || region.type !== 5 || region.permissions !== 3 || region.attributes !== 0 || !(region.address <= base && region.address + region.size >= base + s.bytes)) {
        throw new Error("owned memory region check failed");
      }

      const address = base + ROUNDTRIP_OFFSET;
      const pattern = makePattern(roundtripBytes);
      const writeStarted = Date.now();
      await s.write(address, pattern);
      const writeMs = Date.now() - writeStarted;
      const readStarted = Date.now();
      const observed = await s.readOwned(address, roundtripBytes);
      const readMs = Date.now() - readStarted;
      if (Buffer.compare(pattern, observed) !== 0) {
        let mismatch = -1;
        for (let index = 0; index < pattern.length; index++) {
          if (observed[index] !== pattern[index]) {
            mismatch = index;
            break;
          }
        }
        throw new Error(`owned-memory round-trip mismatch at offset ${mismatch}`);
      }
      const writeKiBps = roundtripBytes / 1024 / Math.max(writeMs, 1) / 1000;
      const readKiBps = roundtripBytes / 1024 / Math.max(readMs, 1) / 1000;
      detail["base"] = base;
      detail["bytes"] = s.bytes;
      detail["aligned"] = true;
      detail["registered"] = true;
      detail["roundtrip"] = { address, bytes: roundtripBytes, matched: true, writeMs, readMs, writeKiBps, readKiBps };
      return true;
    },
    sessionCleanupCheck,
  );
}
