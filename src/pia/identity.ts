/**
 * The pure byte transforms of a Scarlet/Violet station's identity record (port of the
 * non-filesystem parts of pokeldn's `sv/reference.py`).
 *
 * Dropped: `open_fragment`/`open_specs`/`fill_identity`, which read `data/records/*.bin` off disk
 * and mutate a launcher's `argparse` namespace — filesystem and CLI concerns, not wire protocol,
 * and this package makes no OS calls. A caller that has its own fragment bytes can still use
 * `identityTrainer`/`playerName`/`namedRecord` directly on them.
 */

const NAME_OFFSET = 0x13;
const NAME_SIZE = 26;
const TRAINER_ID = 0x0b;
const TRAINER_VERSION = 0x0f;
const TRAINER_GENDER = 0x10;
const TRAINER_LANGUAGE = 0x11;

export interface IdentityTrainer {
  ot: string;
  tid: number;
  sid: number;
  version: number;
  gender: number;
  language: number;
}

/**
 * The trainer record 1 of a station's identity block, decompressed: id pair, version, gender,
 * language and name. `null` for any other record.
 */
export function identityTrainer(record: Uint8Array): IdentityTrainer | null {
  if (record.length < 2 || record[0] !== 0x01 || record[1] !== 0x00 || record.length < NAME_OFFSET + NAME_SIZE) return null;
  const field = record.subarray(NAME_OFFSET, NAME_OFFSET + NAME_SIZE);
  const view = new DataView(record.buffer, record.byteOffset, record.byteLength);
  return {
    ot: decodeUtf16le(field).split('\0')[0] ?? '',
    tid: view.getUint16(TRAINER_ID, true),
    sid: view.getUint16(TRAINER_ID + 2, true),
    version: record[TRAINER_VERSION] as number,
    gender: record[TRAINER_GENDER] as number,
    language: record[TRAINER_LANGUAGE] as number,
  };
}

/** The player name a decompressed record 1 carries. */
export function playerNameOf(record: Uint8Array): string {
  const field = record.subarray(NAME_OFFSET, NAME_OFFSET + NAME_SIZE);
  return decodeUtf16le(field).split('\0')[0] ?? '';
}

/**
 * `record` (already decompressed, the first chunk of a block) with its player called `name`, at
 * most twelve characters.
 */
export function namedRecord(record: Uint8Array, name: string, forLanguage: (name: string, fallback: number) => number): Uint8Array {
  const raw = encodeUtf16le(name);
  if (!name || raw.length > NAME_SIZE - 2) {
    throw new RangeError(`a player name is 1 to ${Math.floor((NAME_SIZE - 2) / 2)} characters, not ${JSON.stringify(name)}`);
  }
  if (record[0] !== 0x01 || record.length < NAME_OFFSET + NAME_SIZE) throw new RangeError('record 1 is not the first chunk of a block');
  const language = forLanguage(name, record[TRAINER_LANGUAGE] as number);
  const namePadded = new Uint8Array(NAME_SIZE);
  namePadded.set(raw.subarray(0, NAME_SIZE));
  const out = new Uint8Array(record.length);
  out.set(record.subarray(0, TRAINER_LANGUAGE));
  out[TRAINER_LANGUAGE] = language;
  out.set(record.subarray(TRAINER_LANGUAGE + 1, NAME_OFFSET), TRAINER_LANGUAGE + 1);
  out.set(namePadded, NAME_OFFSET);
  out.set(record.subarray(NAME_OFFSET + NAME_SIZE), NAME_OFFSET + NAME_SIZE);
  return out;
}

function decodeUtf16le(data: Uint8Array): string {
  // DataView, not a Uint16Array view: `data` is routinely a subarray at an odd byte offset (the
  // name field starts at 0x13), which a Uint16Array constructor refuses.
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const units: number[] = [];
  for (let i = 0; i + 1 < data.length; i += 2) units.push(view.getUint16(i, true));
  return String.fromCharCode(...units);
}

function encodeUtf16le(s: string): Uint8Array {
  const out = new Uint8Array(s.length * 2);
  const view = new DataView(out.buffer);
  for (let i = 0; i < s.length; i++) view.setUint16(i * 2, s.charCodeAt(i), true);
  return out;
}
