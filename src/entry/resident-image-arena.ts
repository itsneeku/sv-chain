/**
 * Declares the resident image's own arena layout (WAIT/SETUP/RESTORE, their
 * template and jmp_bufs) as an `Arena`, so the invariant that actually broke
 * this project twice has a checkable form instead of a comment.
 *
 * The layout itself comes from `@sv-chain/serve`'s already-exported
 * constants -- this module adds no new offsets, it only makes the placement
 * rule `Arena.verify()`-checkable:
 *
 *   WAIT is the lowest resident chain because it is the one re-entered every
 *   request that calls the deep BLOCKING Recv (sdk `nn::socket::detail::Recv`,
 *   non-leaf). `RESIDENT_FRAME_HEADROOM` (32 KiB) sits directly beneath it, so
 *   WAIT's Recv stack descent lands in clear memory and can never reach
 *   SETUP/RESTORE/the WAIT template/the jmp_bufs, all of which sit ABOVE WAIT
 *   and are not re-poked between requests.
 *
 * This bug caught the project twice, in two independent reviews, with the
 * historical broken layout: `SETUP(0xF4000) < RESTORE(0xF4400) < WAIT(0xF4D00)`, 16 KiB headroom
 * placed below SETUP (the wrong chain) instead of below WAIT -- WAIT's Recv
 * at sp≈0xF4D90 had only ~0x8C0 (2240 B) of clear space above RESTORE, which
 * a deep enough Recv frame would smash, corrupting the NOT-re-poked RESTORE
 * chain and crashing on the second request ("iter-1 ok, iter-2 crash", the
 * exact loop-serve iteration-2 signature). `test/entry/resident-image-arena.test.ts`
 * reproduces that historical layout and shows `Arena.verify()` rejects it
 * (`test/entry/resident-image-arena.test.ts`).
 */

import { Arena } from '../rop/index.ts';
import {
  FD_SLOT_OFF,
  JB_OFF,
  JENTRY_OFF,
  JMPBUF_BYTES,
  JWAIT_CHAIN_OFF,
  JWAIT_OFF,
  LISTEN_SA_OFF,
  LPUP_BYTES,
  LPUP_OFF,
  PC_SA_OFF,
  PTHREAD_T_SLOT_OFF,
  RESIDENT_BASE_OFF,
  RESIDENT_FRAME_HEADROOM,
  RESTORE_CHAIN_OFF,
  RESTORE_CHAIN_WORDS,
  SETUP_CHAIN_OFF,
  SETUP_CHAIN_WORDS,
  WAIT_CHAIN_OFF,
  WAIT_CHAIN_WORDS,
  WAIT_TEMPLATE_OFF,
} from '../serve/index.ts';

export interface DeclareResidentImageArenaOptions {
  /** Overrides the headroom checked below WAIT; defaults to the live value
   * (`RESIDENT_FRAME_HEADROOM`) so a caller can probe "how much smaller could
   * this safely get" without editing `@sv-chain/serve`. */
  readonly waitRecvHeadroomBytes?: number;
}

/**
 * Declares every named field of the frozen resident image as an `Arena`
 * region at `arenaBase` (the malloc'd `P`), plus the one deep call (WAIT's
 * blocking `Recv`) the whole layout exists to protect against. Throws (via
 * `Arena.declare`/`Arena.verify`) if any two fields overlap, or if WAIT's
 * declared headroom reaches another region or below `RESIDENT_BASE_OFF`.
 */
export function declareResidentImageArena(
  arenaBase: bigint,
  options: DeclareResidentImageArenaOptions = {},
): { readonly arena: Arena } {
  const arena = new Arena();
  const at = (offset: number) => arenaBase + BigInt(offset);

  const wait = arena.declare({ name: 'wait_chain', start: at(WAIT_CHAIN_OFF), size: WAIT_CHAIN_WORDS * 8 });
  arena.declare({ name: 'setup_chain', start: at(SETUP_CHAIN_OFF), size: SETUP_CHAIN_WORDS * 8 });
  arena.declare({ name: 'restore_chain', start: at(RESTORE_CHAIN_OFF), size: RESTORE_CHAIN_WORDS * 8 });
  arena.declare({ name: 'wait_template', start: at(WAIT_TEMPLATE_OFF), size: WAIT_CHAIN_WORDS * 8 });
  arena.declare({ name: 'jentry', start: at(JENTRY_OFF), size: JMPBUF_BYTES });
  arena.declare({ name: 'jwait', start: at(JWAIT_OFF), size: JMPBUF_BYTES });
  arena.declare({ name: 'jwait_chain', start: at(JWAIT_CHAIN_OFF), size: JMPBUF_BYTES });
  arena.declare({ name: 'jb', start: at(JB_OFF), size: JMPBUF_BYTES });
  arena.declare({ name: 'fd_slot', start: at(FD_SLOT_OFF), size: 8 });
  arena.declare({ name: 'listen_sa', start: at(LISTEN_SA_OFF), size: 16 });
  arena.declare({ name: 'pc_sa', start: at(PC_SA_OFF), size: 16 });
  arena.declare({ name: 'pthread_t_slot', start: at(PTHREAD_T_SLOT_OFF), size: 8 });
  arena.declare({ name: 'lpup', start: at(LPUP_OFF), size: LPUP_BYTES });

  arena.declareDeepCall({
    region: wait,
    headroomBytes: options.waitRecvHeadroomBytes ?? RESIDENT_FRAME_HEADROOM,
    floor: at(RESIDENT_BASE_OFF),
  });
  arena.verify();
  return { arena };
}
