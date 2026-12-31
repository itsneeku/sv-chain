/**
 * The identity a retail joiner sends once it has a seat: 44 records on stream 0x81
 * port 1, in sequence order.
 *
 * The console shows a player only after this. Until then the seat exists at the
 * protocol level — the host has assigned us a variable id and is exchanging
 * session traffic with us — but the game has nothing to draw.
 *
 * The records are a real Scarlet station's identity, captured from an emulated
 * console (pokeldn's `sv/data/records`, see its `reference.py`). They are already
 * zlib-compressed on disk, which is why `buildRecordMessage` sets FLAG_ZLIB and
 * sends them through unchanged.
 */
import { readdir, readFile } from 'node:fs/promises';
import { trace } from '../log.ts';
import { streams } from '../pia/index.ts';
import type { GuestSession } from './guestSession.ts';

const RECORDS_DIR = new URL('./data/records/', import.meta.url);

export interface IdentityRecord {
  readonly sequenceId: number;
  readonly payload: Uint8Array;
}

/** Reads the record set, in sequence order, the way the reference's `--record-set` does. */
export async function loadIdentityRecords(): Promise<IdentityRecord[]> {
  const names = (await readdir(RECORDS_DIR)).filter((n) => n.endsWith('.bin')).sort();
  const records: IdentityRecord[] = [];
  for (const name of names) {
    const sequenceId = Number.parseInt(name.slice(0, -4), 10);
    if (!Number.isInteger(sequenceId)) continue;
    records.push({ sequenceId, payload: new Uint8Array(await readFile(new URL(name, RECORDS_DIR))) });
  }
  return records;
}

/**
 * Sends the identity and returns the next free sequence id on that stream.
 *
 * Only the first record carries INITIALIZED, and the sequence must continue past
 * the highest id sent — the reference notes that only acknowledged records may
 * advance the lowest-pending marker past a gap.
 */
export async function sendIdentity(session: GuestSession, records?: readonly IdentityRecord[]): Promise<number> {
  const set = records ?? (await loadIdentityRecords());
  if (set.length === 0) return 1;

  const first = set[0]!.sequenceId;
  const next = Math.max(...set.map((r) => r.sequenceId)) + 1;
  for (const { sequenceId, payload } of set) {
    const body = streams.buildRecordMessage(payload, sequenceId, streams.JOINER_INDEX, {
      initialized: sequenceId === first,
    });
    // Each record goes into the session's send window under its own id, so an
    // ack that arrives mid-burst releases the right ones and the rest are sent
    // again rather than lost.
    await session.sendStream(streams.PROTOCOL_STREAM, streams.JOINER_INDEX, body, sequenceId);
  }
  // Only once every record is out. Moving the stream to 47 while records 4..46
  // are still unsent would have an ack in between declare a base above them,
  // and the console discards anything that arrives below its base.
  session.streamReached(streams.PROTOCOL_STREAM, streams.JOINER_INDEX, next);

  trace({ rec: 'identity-sent', records: set.length, firstSeq: first, nextSeq: next });
  return next;
}
