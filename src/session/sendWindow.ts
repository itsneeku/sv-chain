/**
 * What we have sent on a reliable stream and the console has not yet acknowledged.
 *
 * A record lost on the air stays pending, the console's lowest-pending stops at
 * its id, and the peer is never announced — which on screen means no player
 * appears. So a joiner keeps every record it sent, declares the lowest one still
 * unacknowledged (not the next one it would send), resends what has gone quiet,
 * and only drops a record when the console's bulk ack names it.
 *
 * Port of pokeldn's `ldn/reliable5.py` `SendWindow`. The release
 * rule is the console's own (`0x74f0ec`): below the ack id, or above it with the
 * matching mask bit set. An ack id of 0 releases nothing (`0x74f0fc`).
 */

/** How many sequence ids past the ack id a bulk ack's mask can name. */
const MASK_BITS = 128;

interface PendingRecord {
  readonly body: Uint8Array;
  sentAt: number;
}

export class SendWindow {
  /** `stream key` -> `sequence id` -> what was sent and when. */
  private readonly pending = new Map<string, Map<number, PendingRecord>>();

  private readonly resendAfterMs: number;

  constructor(resendAfterMs: number) {
    this.resendAfterMs = resendAfterMs;
  }

  /** Records that `body` went out on `stream` as `sequenceId`. A resend keeps its sequence id. */
  sent(stream: string, sequenceId: number, body: Uint8Array, now = Date.now()): void {
    const perStream = this.pending.get(stream) ?? new Map<number, PendingRecord>();
    const already = perStream.get(sequenceId);
    if (already) already.sentAt = now;
    else perStream.set(sequenceId, { body, sentAt: now });
    this.pending.set(stream, perStream);
  }

  /** Applies one bulk-ack entry and returns the sequence ids it released, lowest first. */
  acked(stream: string, ackId: number, mask: Uint8Array = new Uint8Array(0)): number[] {
    if (!ackId) return [];
    const perStream = this.pending.get(stream);
    if (!perStream) return [];
    const released: number[] = [];
    for (const sequenceId of perStream.keys()) {
      if (sequenceId < ackId) {
        released.push(sequenceId);
        continue;
      }
      const bit = sequenceId - ackId - 1;
      if (bit < 0 || bit >= MASK_BITS) continue;
      const byte = mask[bit >> 3] ?? 0;
      if (byte & (1 << (bit & 7))) released.push(sequenceId);
    }
    released.sort((a, b) => a - b);
    for (const sequenceId of released) perStream.delete(sequenceId);
    return released;
  }

  /**
   * The lowest sequence id still unacknowledged on `stream`, or `fallback` when
   * nothing is pending. This is the most a message's lowest-pending field may
   * declare: declared above it, the console moves its base past records it has
   * not seen, and they are discarded when they arrive.
   */
  lowest(stream: string, fallback: number): number {
    const perStream = this.pending.get(stream);
    if (!perStream || perStream.size === 0) return fallback;
    let lowest = Infinity;
    for (const sequenceId of perStream.keys()) if (sequenceId < lowest) lowest = sequenceId;
    return lowest === Infinity ? fallback : lowest;
  }

  /** Everything quiet for longer than the resend interval, lowest id first. */
  due(now = Date.now()): { stream: string; sequenceId: number; body: Uint8Array }[] {
    const out: { stream: string; sequenceId: number; body: Uint8Array }[] = [];
    for (const [stream, perStream] of this.pending) {
      for (const [sequenceId, record] of perStream) {
        if (now - record.sentAt >= this.resendAfterMs) out.push({ stream, sequenceId, body: record.body });
      }
    }
    out.sort((a, b) => a.sequenceId - b.sequenceId);
    return out;
  }

  /** True while anything is still waiting to be acknowledged. */
  get hasPending(): boolean {
    for (const perStream of this.pending.values()) if (perStream.size > 0) return true;
    return false;
  }
}
