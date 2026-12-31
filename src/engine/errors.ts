/**
 * Error classes the ladder's teardown rules key off:
 * `Transient` — retry; `Clean` — fail, the console is fine; `Boundary` — the
 * console needs a reboot before anything else touches it. Every throw out of
 * this package's exchange loop and engine wiring must be one of these three,
 * never a bare `Error`, so a caller can tell them apart without parsing text.
 */

export class TransientError extends Error {
  override readonly name = "TransientError";
}

export class CleanError extends Error {
  override readonly name = "CleanError";
}

export class BoundaryError extends Error {
  override readonly name = "BoundaryError";
}

export type ClassifiedError = TransientError | CleanError | BoundaryError;

export function isClassifiedError(error: unknown): error is ClassifiedError {
  return error instanceof TransientError || error instanceof CleanError || error instanceof BoundaryError;
}
