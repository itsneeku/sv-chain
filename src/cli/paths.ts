/**
 * Where the two user-supplied things live, resolved from this file's own
 * location so no caller — npm script, shell, systemd unit — has to carry a
 * path. Both sit under `sv-chain/res/`, which is gitignored: a fresh clone
 * has the folder and neither of its contents, so both checks below have to say
 * what is missing and where to put it.
 *
 * Checked before the radio opens, never after: a lobby is good for one seat,
 * so a missing file must not cost one.
 */
import { existsSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** `sv-chain/res/` — two levels up from `src/cli/`. */
const RES_DIR = new URL('../../res/', import.meta.url);

export const DEFAULT_KEYS_PATH = fileURLToPath(new URL('prod.keys', RES_DIR));
export const DEFAULT_HEN_DIR = fileURLToPath(new URL('kaihen/', RES_DIR)).replace(/\/$/, '');

/** `--keys`, else `SV_CHAIN_KEYS`, else `res/prod.keys`. Throws naming the folder and the flag. */
export function resolveKeysPath(flagValue: string | undefined): string {
  const path = flagValue ?? process.env['SV_CHAIN_KEYS'] ?? DEFAULT_KEYS_PATH;
  if (!existsSync(path)) {
    throw new Error(
      `prod.keys not found at ${path}.\n` +
        `  Drop your dump at ${DEFAULT_KEYS_PATH} (it is gitignored), or name another with --keys PATH or SV_CHAIN_KEYS.`,
    );
  }
  return path;
}

/** `--hen-dir`, else `res/kaihen`. Throws naming the folder and the flag when the release is not there. */
export function resolveHenDir(flagValue: string | undefined): string {
  const dir = flagValue ?? DEFAULT_HEN_DIR;
  const missing = (why: string) =>
    new Error(
      `${why}: ${dir}.\n` +
        `  The kaiHEN release is not in the repository. Unpack one into ${DEFAULT_HEN_DIR}/ (it is gitignored), or name another with --hen-dir DIR.\n` +
        `  Without it the ladder runs the engine's own probe payload: every rung PASSes and kaiHEN is never reached.`,
    );
  if (!statSync(dir, { throwIfNoEntry: false })?.isDirectory()) throw missing('kaiHEN release directory is missing');
  if (readdirSync(dir).length === 0) throw missing('kaiHEN release directory is empty');
  return dir;
}
