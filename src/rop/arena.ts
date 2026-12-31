/**
 * Declares the layout of one arena (a malloc'd buffer, the fixed main-module
 * scratch window, ...): every named region inside it, and -- the point of
 * this file -- whether a region's chain may push a real callee's stack frame
 * below itself, and whether that headroom actually lands on empty space.
 *
 * This is the "declared arena zones, explicit size assertions, and a way to
 * assert that call sites sit below every word still needed" piece: the two
 * live incidents behind it — the loop-serve iteration-2 crash and the
 * WAIT/RESTORE layout bug — were both a chain's own words landing in the
 * blast radius of some OTHER chain's real callee. `Arena.verify()` turns
 * that into a thrown error instead of a console reboot.
 */

export class ArenaError extends Error {}

export interface Region {
  readonly name: string;
  readonly start: bigint;
  /** Bytes; must be positive. */
  readonly size: number;
}

function regionEnd(r: Region): bigint {
  return r.start + BigInt(r.size);
}

function overlaps(aStart: bigint, aEnd: bigint, bStart: bigint, bEnd: bigint): boolean {
  return aStart < bEnd && bStart < aEnd;
}

/**
 * Declares that executing the chain at `region` may, before it returns
 * control to the chain, push a real callee stack frame up to `headroomBytes`
 * BELOW `region.start`: the chain that makes deep calls sits lowest, with
 * headroom under it, and everything else sits above. `floor`, if
 * given, is the lowest address anything in the arena may ever use (e.g. the
 * arena's own base) -- the headroom must not reach below it either.
 */
export interface DeepCall {
  readonly region: Region;
  readonly headroomBytes: number;
  readonly floor?: bigint;
}

/** One arena's regions and deep-call declarations, with overlap checking. */
export class Arena {
  private readonly regions: Region[] = [];
  private readonly deepCalls: DeepCall[] = [];

  /** Declares a region; throws if it overlaps one already declared. */
  declare(region: Region): Region {
    if (region.size <= 0) {
      throw new ArenaError(`region '${region.name}' must have a positive size, got ${region.size}`);
    }
    const end = regionEnd(region);
    for (const other of this.regions) {
      if (overlaps(region.start, end, other.start, regionEnd(other))) {
        throw new ArenaError(
          `region '${region.name}' [0x${region.start.toString(16)}, 0x${end.toString(16)}) overlaps ` +
            `region '${other.name}' [0x${other.start.toString(16)}, 0x${regionEnd(other).toString(16)})`,
        );
      }
    }
    this.regions.push(region);
    return region;
  }

  /** Declares a region's deep-call headroom. Checked by `verify()`, not here --
   * declaration order inside one arena build should not matter. */
  declareDeepCall(call: DeepCall): void {
    this.deepCalls.push(call);
  }

  list(): readonly Region[] {
    return this.regions;
  }

  /**
   * Throws unless every declared deep call's headroom is clear of every
   * other declared region (and of its floor, if one was given). Call this
   * once the arena's whole layout -- every region and every deep call -- has
   * been declared; it is the "refuse a chain that violates them" gate.
   */
  verify(): void {
    for (const call of this.deepCalls) {
      const headStart = call.region.start - BigInt(call.headroomBytes);
      if (call.floor !== undefined && headStart < call.floor) {
        throw new ArenaError(
          `'${call.region.name}' needs ${call.headroomBytes} bytes of headroom below ` +
            `0x${call.region.start.toString(16)}, which reaches 0x${headStart.toString(16)}, ` +
            `below the arena floor 0x${call.floor.toString(16)}`,
        );
      }
      for (const other of this.regions) {
        if (other === call.region) continue;
        if (overlaps(headStart, call.region.start, other.start, regionEnd(other))) {
          throw new ArenaError(
            `'${call.region.name}' deep call needs headroom [0x${headStart.toString(16)}, ` +
              `0x${call.region.start.toString(16)}), which overlaps region '${other.name}' ` +
              `[0x${other.start.toString(16)}, 0x${regionEnd(other).toString(16)})`,
          );
        }
      }
    }
  }
}
