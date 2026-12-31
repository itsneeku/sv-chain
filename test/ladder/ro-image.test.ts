// The RO image has the nastiest failure mode on the ladder: name no image and the run falls back
// to the engine's own 4.7 KB probe payload with `variant: "probe"`. Every rung still passes, the
// report still says PASS, and kaiHEN is simply never reached — past the reboot boundary, for
// nothing. The runbook passes only `--hen-dir`, so deriving the image from the
// release is what makes that command mean what it says.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deriveRoImage, newRoLadderState } from '../../src/ladder/ro/state.ts';

const HEN_DIR = fileURLToPath(new URL('../../res/kaihen', import.meta.url));

test('a kaiHEN release yields the RO image the ladder needs', { skip: existsSync(HEN_DIR) ? false : 'res/kaihen is not present' }, () => {
  // `hen.cjs:33-35` and serve_qualify_live.py's `_derive_ro_image`: the release keeps it here.
  const image = deriveRoImage(HEN_DIR);
  assert.match(image, /sdcard\/kaihen\/bin\/ro\/main$|(?:^|\/)ro\/main$/);
  // A real file, not just a path that exists: `existsSync` is true for a directory, and the
  // Python this mirrors asks `is_file()`.
  assert.ok(statSync(image, { throwIfNoEntry: false })?.isFile(), `${image} is not a file`);
  // Small enough for `MAX_RO_IMAGE_BYTES` (0x40000, package.cjs:41) — over it, `ro-package`
  // dies inside the console request, past the reboot boundary.
  assert.ok(statSync(image).size <= 0x40000, `${image} is too big for the RO package`);
});

test('naming only the release directory selects that image, not the probe payload', { skip: existsSync(HEN_DIR) ? false : 'res/kaihen is not present' }, () => {
  const state = newRoLadderState({ henDir: HEN_DIR });
  // The literal path, not `deriveRoImage` again — comparing the function against itself holds
  // even when the derivation is garbage.
  assert.equal(state.roImage, join(HEN_DIR, 'sdcard', 'kaihen', 'bin', 'ro', 'main'));
  // `support.ts`/`preconditions.ts` both read "an image was named" as "use the ready variant",
  // which is the kaiHEN frontend path; without the image they would pick `probe`.
  assert.ok(state.roImage, 'no image means the ladder would silently run the probe payload');
});

test('an explicitly named image wins over the release', () => {
  const state = newRoLadderState({ henDir: HEN_DIR, roImage: '/somewhere/else/main' });
  assert.equal(state.roImage, '/somewhere/else/main');
});

test('no release directory leaves the image unset for the caller default', () => {
  assert.equal(newRoLadderState({}).roImage, undefined);
});

test('a release directory holding no image still names one, so the run fails loudly', () => {
  // Matching serve_qualify_live.py's `_derive_ro_image`, which returns the path it looked for.
  // A named image selects the `ready` variant, and the host preconditions then refuse the run
  // with "RO payload image is missing". Returning nothing would fall back to `probe` and run the
  // engine's own payload — passing every rung without ever reaching kaiHEN.
  const wrong = join(HEN_DIR, 'sdcard');
  assert.equal(deriveRoImage(wrong), join(wrong, 'sdcard', 'kaihen', 'bin', 'ro', 'main'));
  assert.equal(newRoLadderState({ henDir: wrong }).roImage, deriveRoImage(wrong));
});
