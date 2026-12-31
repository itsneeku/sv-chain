/**
 * Say goodbye on the console itself once a run is over.
 *
 *  - The whole chain reached kaiHEN  -> a ":3" dialog, and, with `--force-close`,
 *    then force-close the game.
 *  - A rung failed                   -> a ":(" dialog, and nothing else (the
 *    game is left exactly where the failure left it, regardless of
 *    `--force-close`).
 *
 * The dialog always runs, for any run that got far enough to have a worker;
 * `--force-close` only decides whether a *successful* run also exits the game
 * afterward. This is the only thing in the project that drives the system
 * error applet from our resident worker thread, and no run has exercised that
 * path, so it is UNPROVEN on hardware until a live run shows the dialog. If the
 * applet call ever hangs it hangs here, at the very end of an otherwise
 * complete run, not in the middle of the chain.
 *
 * Two native calls, both offsets read from Ghidra on Violet 4.0.0 (sdk text
 * CRC-32 0xf9cddb7a):
 *  - nn::err::ShowApplicationError(ApplicationErrorArg&)    sdk + 0x182c30
 *    (copies 0x1014 bytes of the arg into an error-applet, starts it, waits for
 *    dismissal, then closes it — so this call BLOCKS the worker until the user
 *    presses A)
 *  - nn::os::detail::...::ExitProcessImpl()                 sdk + 0x37af04
 *    (svcExitProcess wrapper; never returns, so no reply ever comes back)
 *
 * Both calls go out in ONE request chain. The worker is single-threaded —
 * `ShowApplicationError` blocks it, so a *separate* follow-up request could not
 * be processed until the dialog was dismissed. Putting both in one chain lets
 * the worker run the dialog and then the force-close back to back, on its own,
 * after the host has moved on. The host never waits for the dismissal: it fires
 * the chain, waits only long enough for the datagram to leave, and returns. No
 * reply is needed — on success the process is gone, and a no-reply resend is a
 * resend-B (a reply-fetch), not a re-run, so the dialog is never shown twice.
 *
 * The 0x1014-byte ApplicationErrorArg is staged in our own arena, at
 * `P + 0xF0000` — the 64 KiB tail past the B region and the resume context
 * (`@sv-chain/serve`'s arena map: B ends at RESUME_CTX_OFF 0xeff00, the arena
 * is 0x100000), which nothing else uses and which the farewell is the last
 * thing to touch. It is built whole and zero-filled, so the gaps are zero
 * regardless of what was there. Layout from the decompiled constructor
 * `nn::err::ApplicationErrorArg::ApplicationErrorArg`:
 *   +0x00 u16  0x0102            (version tag)
 *   +0x08 u32  error code number
 *   +0x0c      language code,   NUL-terminated, <= 8 bytes
 *   +0x14      dialog message,  NUL-terminated, <= 0x7ff
 *   +0x814     full-screen message, NUL-terminated, <= 0x7ff
 */
import type { RungName, RungResult } from "./types.ts";

/** `nn::err::ShowApplicationError`, sdk-relative (Ghidra /v4.0.0/sdk @0x7100182c30). */
const SDK_SHOW_APPLICATION_ERROR = 0x182c30;
/** `nn::os::detail::ThreadManagerImplByHorizon::ExitProcessImpl`, sdk-relative (Ghidra /v4.0.0/sdk @0x710037af04). Never returns. */
const SDK_EXIT_PROCESS_IMPL = 0x37af04;

/** Where the arg is staged inside the arena: the free tail past B and the resume context. */
const FAREWELL_ARG_OFFSET = 0xf0000;
const ERROR_ARG_BYTES = 0x1014;
/** A plain, in-range application error code number — only the applet's own prefix is shown around it. */
const FAREWELL_ERROR_CODE = 1337;
/**
 * How long the host lingers after firing the chain, so the datagram is on the
 * wire before the transport is torn down. It does NOT wait for the dialog to be
 * dismissed — the console carries the dialog (and the force-close) on its own.
 */
const SEND_SETTLE_MS = 2_000;

/** One native call: `sdk + offset` with up to four word arguments. */
interface FarewellCall {
  readonly offset: number;
  readonly args: readonly number[];
}

/** The minimum of `NativeClient` (`ns2jb/engine/lib/native.cjs`) the farewell uses. */
export interface FarewellNative {
  /** Run several calls as ONE request chain (`exchange([{offset, args}, ...])`). */
  exchange(calls: readonly FarewellCall[]): Promise<{ result: bigint; output: Uint8Array }>;
  write(address: number, bytes: Uint8Array): Promise<void>;
}

export type FarewellOutcome = "success" | "failure";

/**
 * What the farewell should do for a finished run, or `null` for "say nothing":
 *  - every rung passed AND the last one was `hen-start`  -> "success"
 *  - any rung failed                                     -> "failure"
 *  - all passed but this was not a kaiHEN run            -> null
 */
export function farewellOutcome(results: readonly RungResult[], stages: readonly RungName[]): FarewellOutcome | null {
  if (results.some((result) => !result.passed)) return "failure";
  const reachedHenStart = results.length === stages.length && stages.length > 0 && stages[stages.length - 1] === "hen-start" && results.every((result) => result.passed);
  return reachedHenStart ? "success" : null;
}

function writeAscii(buffer: Uint8Array, at: number, text: string): void {
  for (let i = 0; i < text.length; i++) buffer[at + i] = text.charCodeAt(i) & 0x7f;
}

/** The 0x1014-byte `ApplicationErrorArg`, built whole so every gap is zero. */
export function buildErrorArg(code: number, message: string): Uint8Array {
  const buffer = new Uint8Array(ERROR_ARG_BYTES);
  const view = new DataView(buffer.buffer);
  view.setUint16(0x00, 0x0102, true);
  view.setUint32(0x08, code >>> 0, true);
  writeAscii(buffer, 0x0c, "en-US");
  writeAscii(buffer, 0x14, message); // dialog
  writeAscii(buffer, 0x814, message); // full-screen
  return buffer;
}

/** Settle after `ms` whether `work` resolved, rejected, or neither; the timer is cleared so it never keeps the process alive. */
function settleWithin(work: Promise<unknown>, ms: number): Promise<void> {
  return new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, ms);
    work.then(
      () => {
        clearTimeout(timer);
        resolve();
      },
      () => {
        clearTimeout(timer);
        resolve();
      },
    );
  });
}

/**
 * Stage the arg, then fire the dialog (and, when `forceClose` is set and the
 * outcome is a success, the force-close) as one chain and return without
 * waiting for the user to dismiss it. The host lingers only `SEND_SETTLE_MS` so
 * the datagram is sent before the transport closes.
 */
export async function showFarewell(native: FarewellNative, addresses: { sdk: number; scratch: number }, outcome: FarewellOutcome, forceClose: boolean): Promise<void> {
  const message = outcome === "success" ? ":3" : ":(";
  const arg = buildErrorArg(FAREWELL_ERROR_CODE, message);

  const argPtr = addresses.scratch + FAREWELL_ARG_OFFSET;
  // The engine's write path requires a Node Buffer (`Buffer.isBuffer`), not a bare Uint8Array.
  await native.write(argPtr, Buffer.from(arg));

  // One chain: show the dialog, then — only on success, and only with
  // `forceClose` — force-close. The worker runs them in order on its own; we
  // do not wait for dismissal.
  // `exchange` takes exactly four args per call (unlike `call`, it does not pad).
  const calls: FarewellCall[] = [{ offset: SDK_SHOW_APPLICATION_ERROR, args: [argPtr, 0, 0, 0] }];
  if (outcome === "success" && forceClose) calls.push({ offset: SDK_EXIT_PROCESS_IMPL, args: [0, 0, 0, 0] });

  // Fire and forget: the chain blocks on the console until the user presses A,
  // and never replies on success (the process exits). Wait only for the send.
  await settleWithin(native.exchange(calls), SEND_SETTLE_MS);
}
