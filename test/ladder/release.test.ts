// The kaiHEN release checks, which are pure `stat` over a directory: no console, no radio.
// Each test builds a release shape on disk and asks what the host makes of it.
//
// The shapes matter more than the code here. A badly shaped release used to be found at R10,
// past the point where a failure costs a console reboot, and a wrapper directory left by an
// unzip reported itself as a missing RO payload three levels deep.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectRelease, releasePlanLines, validateHenRelease } from "../../src/ladder/index.ts";
import { fileStageDeadlineMs, FILES_MATCH_MS } from "../../src/ladder/rungs/hen-stage.ts";

/** The 17-file shape of a real kaiHEN release, with the sizes that matter kept real. */
async function writeRelease(root: string, options: { wrapper?: string; bootstrapBytes?: number } = {}): Promise<string> {
  const ship = options.wrapper ? join(root, options.wrapper) : root;
  const sdcard = join(ship, "sdcard");
  await mkdir(join(sdcard, "kaihen", "bin", "ro"), { recursive: true });
  await mkdir(join(sdcard, "kaihen", "lib"), { recursive: true });
  await mkdir(join(sdcard, "switch", "ounceshell"), { recursive: true });

  await writeFile(join(ship, "bootstrap.bin"), Buffer.alloc(options.bootstrapBytes ?? 35_016));
  await writeFile(join(sdcard, "hbmenu.nro"), Buffer.alloc(2048));
  await writeFile(join(sdcard, "switch", "hpak.nro"), Buffer.alloc(1024));
  await writeFile(join(sdcard, "switch", "ounceshell", "ounceshell.nro"), Buffer.alloc(4096));
  await writeFile(join(sdcard, "kaihen", "bin", "ro", "main"), Buffer.alloc(512));
  await writeFile(join(sdcard, "kaihen", "lib", "libounce.so.1"), Buffer.alloc(256));
  return ship;
}

async function scratch(): Promise<string> {
  return mkdtemp(join(tmpdir(), "sv-chain-release-"));
}

test("a well-formed release is read whole: files, bytes, largest, bootstrap and the RO image", async () => {
  const dir = await scratch();
  try {
    await writeRelease(dir);
    const release = inspectRelease(dir);

    assert.equal(release.ok, true);
    assert.equal(release.files.length, 5);
    assert.equal(release.totalBytes, 2048 + 1024 + 4096 + 512 + 256);
    assert.equal(release.largest?.target, "/switch/ounceshell/ounceshell.nro");
    assert.equal(release.bootstrapBytes, 35_016);
    assert.equal(release.roMainBytes, 512);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the wrapper directory an unzip leaves behind is named, and nothing is guessed at", async () => {
  const dir = await scratch();
  try {
    await writeRelease(dir, { wrapper: "kaihen_1_0_0" });
    const release = inspectRelease(dir);

    assert.equal(release.ok, false);
    // The old failure was "RO payload image is missing: .../res/kaihen/sdcard/kaihen/bin/ro/main".
    assert.match(release.problem!, /does not look like a kaiHEN release/);
    assert.match(release.problem!, /kaihen_1_0_0/);
    assert.match(release.problem!, /point --hen-dir there/);
    // Named, never used: nothing was read out of the wrapper.
    assert.equal(release.files.length, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("two candidate wrapper directories name neither, since there is nothing to point at", async () => {
  const dir = await scratch();
  try {
    await writeRelease(dir, { wrapper: "kaihen_1_0_0" });
    await writeRelease(dir, { wrapper: "kaihen_1_0_1" });
    const release = inspectRelease(dir);

    assert.equal(release.ok, false);
    assert.doesNotMatch(release.problem!, /kaihen_1_0_/);
    assert.match(release.problem!, /no sdcard\/ folder/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("validateHenRelease refuses an oversized bootstrap.bin, naming the limit it broke", async () => {
  const dir = await scratch();
  try {
    await writeRelease(dir, { bootstrapBytes: 0xff80 + 1 });
    assert.throws(
      () => validateHenRelease(dir, { stage: false, start: true }),
      /bootstrap\.bin size 65409 exceeds 0xff80/,
    );
    // The same release is fine for hen-stage, which never maps the bootstrap.
    assert.doesNotThrow(() => validateHenRelease(dir, { stage: true, start: false }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("--keep-shared-files stages only /kaihen/**, and drops the delete that goes with the rest", async () => {
  const dir = await scratch();
  try {
    await writeRelease(dir);

    const full = releasePlanLines(inspectRelease(dir));
    assert.match(full.join("\n"), /\/hbmenu\.nro/);
    assert.match(full.join("\n"), /Will be deleted: \/switch\/ounceshell\.nro/);

    const kept = releasePlanLines(inspectRelease(dir), { keepSharedFiles: true }).join("\n");
    assert.doesNotMatch(kept, /Will be written to the SD card:.*hbmenu/);
    // Deleting the old OunceShell without writing its replacement would take away a working
    // one, so the delete has to go when the replacement does.
    assert.doesNotMatch(kept, /Will be deleted/);
    assert.match(kept, /Left alone \(--keep-shared-files\): /);
    assert.match(kept, /\/kaihen\/\*\* \(2 files\)/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the plan says what is written and that nothing else is touched", async () => {
  const dir = await scratch();
  try {
    await writeRelease(dir);
    const lines = releasePlanLines(inspectRelease(dir));
    assert.match(lines[0]!, /^kaiHEN release: 5 files, 0\.0 MiB/);
    assert.equal(lines.at(-1), "Nothing else on the card is read or modified.");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the file-stage deadline scales with the file and still fails fast on a small one", () => {
  const MiB = 1024 * 1024;
  // Small files keep the old floor: a hung console surfaces as quickly as it ever did.
  assert.equal(fileStageDeadlineMs(50 * 1024), 75_000);
  assert.equal(fileStageDeadlineMs(1_054_601), 75_000);

  // kaiHEN's largest file, the one with 29% margin on its single successful transfer.
  const ounceshell = fileStageDeadlineMs(22_352_203);
  assert.ok(ounceshell > 170_000 && ounceshell < 200_000, `${ounceshell} ms for 22.35 MB`);

  // Monotonic, and bounded by the 32 MiB per-file cap the host refuses above.
  assert.ok(fileStageDeadlineMs(32 * MiB) > fileStageDeadlineMs(12 * MiB));
  assert.ok(fileStageDeadlineMs(32 * MiB) < 5 * 60_000);

  // Never below the engine's own wait for the same file — the rule the whole table follows.
  const engineMs = (bytes: number) => Math.max(60_000, Math.ceil((bytes / (128 * 1024)) * 1000));
  for (const bytes of [0, 50 * 1024, 7 * MiB, 12 * MiB, 22 * MiB, 32 * MiB]) {
    assert.ok(fileStageDeadlineMs(bytes) > engineMs(bytes), `host deadline must exceed the engine's at ${bytes} B`);
  }
});

test("the files-match deadline covers the largest release the host will accept", () => {
  const MiB = 1024 * 1024;
  // The engine scales `root-native-files-match` by the total bytes it must hash, at a 512 KiB/s
  // floor. The host's own wait has to stay above that or it would fire first and hide the
  // engine's error. 128 MiB is the biggest release `validateHenRelease` lets through.
  const engineMs = (bytes: number) => Math.max(60_000, Math.ceil((bytes / (512 * 1024)) * 1000));
  for (const bytes of [0, 60 * MiB, 128 * MiB]) {
    assert.ok(FILES_MATCH_MS > engineMs(bytes), `host must wait longer than the engine at ${bytes} B`);
  }
  // A real release gets more than the flat 60 s it used to be silently capped at.
  assert.ok(engineMs(59.9 * MiB) > 60_000);
});
