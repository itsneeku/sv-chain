/**
 * Reads `prod.keys` into the map `@sv-chain/ldn`'s key derivation expects.
 *
 * The file is `name = hex` per line, with `#` comments and blank lines. Names are
 * lowercased because the dumpers disagree on case. Nothing here validates WHICH
 * keys are present — `@sv-chain/ldn` raises a precise error naming the one it wanted,
 * which is more useful than a generic complaint from here.
 */
import { readFile } from 'node:fs/promises';
import { trace } from '../log.ts';

export async function loadProdKeys(path: string): Promise<ReadonlyMap<string, Uint8Array>> {
  const text = await readFile(path, 'utf8');
  const keys = new Map<string, Uint8Array>();
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    const name = line.slice(0, eq).trim().toLowerCase();
    const value = line.slice(eq + 1).trim();
    if (!name || !/^[0-9a-fA-F]+$/.test(value) || value.length % 2 !== 0) continue;
    keys.set(name, Uint8Array.from(Buffer.from(value, 'hex')));
  }
  if (keys.size === 0) throw new Error(`${path} holds no keys; is it really a prod.keys dump?`);
  // Key NAMES only, never their bytes or anything derived from them — see @sv-chain/log's own
  // comment on `redacted()` for why that line can never move.
  trace({ rec: 'keys-loaded', count: keys.size, names: [...keys.keys()] });
  return keys;
}
