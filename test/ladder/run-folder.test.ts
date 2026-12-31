// stage2 is the first rung that writes scratch bookkeeping, and it only gets there after five
// rungs have already run on the console — so a run folder in the wrong shape costs a whole live
// run to discover. It did: "Scratch owner is not inside the runs workspace".
//
// This checks our layout with the frozen engine's own module rather than against a copy of its
// rules, so a change on either side shows up here instead of on hardware.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ConsoleExchange, MockConsole, NodeUdpTransport } from '../../src/engine/index.ts';
import { makeRunFolderLocation, setupRunFolder } from '../../src/ladder/run-folder.ts';

const P = 0x2000000000;
const MAIN = 0x7100000000;
const SDK = 0x7100600000;

const requireEngine = createRequire(import.meta.url);
const SCRATCH_OWNERS = fileURLToPath(new URL('../../ns2jb/engine/switch2/scratch-owners.cjs', import.meta.url));

interface ScratchOwners {
  registerScratchOwner(current: string, owner: { session: string; source: string; scratch: string }): Promise<{ session: string }>;
  listScratchOwners(current: string): Promise<{ session: string }[]>;
  retireScratchOwner(current: string, record: { session: string }): Promise<unknown>;
}

test("the engine's own scratch bookkeeping accepts our run folder", async () => {
  const owners = requireEngine(SCRATCH_OWNERS) as ScratchOwners;
  const { root, session, dir } = await makeRunFolderLocation();
  try {
    // The report stage2 writes next to its run folder; the engine stores its path relative to the
    // runs workspace, so it has to live inside it.
    const reports = join(dir, 'switch2', 'memory');
    await mkdir(reports, { recursive: true });
    const source = join(reports, `reserved-gap-${'1'.repeat(13)}.json`);
    await writeFile(source, '{}\n');

    const registered = await owners.registerScratchOwner(dir, { session, source, scratch: `/NS2_GAP_${'1'.repeat(13)}` });
    assert.equal(registered.session, session);

    const listed = await owners.listScratchOwners(dir);
    assert.deepEqual(
      listed.map((o) => o.session),
      [session],
      'the owner we registered should be the one the engine lists back',
    );

    await owners.retireScratchOwner(dir, registered);
    assert.deepEqual(await owners.listScratchOwners(dir), [], 'retiring should leave no owner behind');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

async function connectedRunFolder() {
  const mock = await MockConsole.start({ P, main: MAIN, sdk: SDK });
  const transport = await NodeUdpTransport.bind({ remoteAddress: '127.0.0.1', remotePort: mock.port });
  const exchange = new ConsoleExchange({ P, main: MAIN, sdk: SDK, transport, consolePort: mock.port, responseTimeoutMs: 500, requestTimeoutMs: 4000 });
  const runFolder = await setupRunFolder({ addresses: { scratch: P, main: MAIN, sdk: SDK }, exchange });
  return { mock, runFolder };
}

// The failing run on 2026-12-31 left nothing to read because `close()` removed the run folder
// unconditionally, pass or fail. `close(false)` is the fix: the folder must
// still be on disk afterward so a failed run's reports survive.
test('close(false) keeps the run folder on disk; close(true) removes it', { timeout: 15_000 }, async () => {
  const { mock, runFolder } = await connectedRunFolder();
  const root = runFolder.dir.split('/runs/')[0]!;
  try {
    assert.ok(existsSync(root), 'the run folder should exist right after setup');
    await runFolder.close(false);
    assert.ok(existsSync(root), 'a failed run must keep its folder');
  } finally {
    await rm(root, { recursive: true, force: true });
    await mock.close();
  }
});

test('close() with no argument defaults to success and removes the folder', { timeout: 15_000 }, async () => {
  const { mock, runFolder } = await connectedRunFolder();
  const root = runFolder.dir.split('/runs/')[0]!;
  try {
    assert.ok(existsSync(root));
    await runFolder.close();
    assert.ok(!existsSync(root), 'a successful run should not leave its folder behind');
  } finally {
    await mock.close();
  }
});
