// The RO → kaiHEN ladder's offline half.
//
// R2–R5 and R8 cannot be checked honestly without hardware: they read real fsp-srv memory and race real IPC, so a mock that
// "passed" them would be a lie. What *is* checkable offline is the harness's
// own judgement, and that is what these tests cover — the rules that decide
// whether a console needs a reboot, and the host-side checks that are meant
// to fail before the console is committed:
//
//  1. a hold file without the deferred fused Stage-2 proof is refused;
//  2. the reboot boundary is real: a failure at or after ro-fs-bootstrap
//     records it and writes the marker, and a pre-boundary failure does not
//     — the one negative control worth building;
//  3. the holder refuses to retire a native-RO acquisition unless the ladder
//     actually finished at ro-activate or later;
//  4. the kaiHEN release in res/kaihen enumerates and budgets as the live run
//     expects;
//  5. a client rung without ro-hold ahead of it is rejected.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import {
  decideShutdown, filesToDelete, loadRoHold, newRoLadderState, runRoFsBootstrap, runRoRoot, sdcardFiles,
  validateRoHostPreconditions, validateRoStageOrder, type RungContext, type RungName,
} from "../../src/ladder/index.ts";

const KAIHEN_DIR = fileURLToPath(new URL("../../res/kaihen", import.meta.url));

const DEFERRED_PROOF = { writeQualification: "retained-promotion", proofTransport: "fused-transaction-pending" };

/** A run folder with a published hold and its report. Nothing here is friendlier than a live run's files. */
function heldRun(proof: unknown = DEFERRED_PROOF): { ctx: RungContext; session: string; reportFile: string; requireFailing: (message: string) => RungContext["requireRun"] } {
  const runDir = mkdtempSync(join(tmpdir(), "sv-chain-ro-"));
  const session = "switch2-TEST01";
  mkdirSync(join(runDir, "switch2"), { recursive: true });
  const reportFile = join(runDir, "switch2", "memory", "report.json");
  mkdirSync(join(runDir, "switch2", "memory"), { recursive: true });
  writeFileSync(reportFile, JSON.stringify({ session, cases: [] }));
  writeFileSync(
    join(runDir, "switch2", "ro-hold.json"),
    JSON.stringify({ session, report: reportFile, socketPath: join(runDir, "control.sock"), supervisorReport: join(runDir, "supervisor.json"), proof, pid: process.pid, file: join(runDir, "switch2", "ro-hold.json") }),
  );

  const requireFailing = (message: string): RungContext["requireRun"] => (relative: string) => {
    if (relative !== "./switch2/tools/fs-memory.cjs") throw new Error(`unexpected require in this test: ${relative}`);
    return {
      connect: async () => ({
        info: { session },
        reportFile,
        request: async () => {
          throw new Error(message);
        },
      }),
    };
  };

  const ctx: RungContext = { runDir, requireRun: requireFailing("unused"), live: {}, ro: newRoLadderState() };
  return { ctx, session, reportFile, requireFailing };
}

test("a hold file without the deferred fused Stage-2 proof is refused", { timeout: 15_000 }, () => {
  const held = heldRun();
  assert.equal(loadRoHold(held.ctx).session, held.session);

  // A retired or already-redeemed acquisition re-exports neither field; every
  // rung after it would be meaningless, so loading must fail, not warn.
  const retired = heldRun({ qualification: "deferred-fused-transaction" });
  assert.throws(() => loadRoHold(retired.ctx), /does not carry the deferred fused Stage-2 proof/);
});

test("the reboot boundary: ro-fs-bootstrap records it and writes the marker, ro-root does not", { timeout: 30_000 }, async () => {
  const layoutRejected = "Dynamic fused helper derived an invalid FS layout";

  const boundary = heldRun();
  const boundaryCtx: RungContext = { ...boundary.ctx, requireRun: boundary.requireFailing(layoutRejected) };
  const bootstrap = await runRoFsBootstrap(boundaryCtx);
  assert.equal(bootstrap.verdict, "FAIL");
  assert.match(bootstrap.error ?? "", new RegExp(layoutRejected));
  assert.equal(bootstrap.detail["rebootBoundary"], true);
  assert.equal(bootstrap.detail["rebootRequired"], true);
  assert.equal((bootstrap.cleanup as Record<string, unknown>)["rebootRequired"], true);
  assert.equal((bootstrap.cleanup as Record<string, unknown>)["cleanedUp"], false);
  assert.ok(existsSync(join(boundaryCtx.runDir, "switch2", "ro-reboot-required.json")), "a boundary failure must leave the reboot marker the holder reads");

  const early = heldRun();
  const earlyCtx: RungContext = { ...early.ctx, requireRun: early.requireFailing("fsp-srv refused a PID-initialized private session") };
  const root = await runRoRoot(earlyCtx);
  assert.equal(root.verdict, "FAIL");
  assert.equal(root.detail["rebootBoundary"], false);
  assert.equal(root.detail["rebootRequired"], undefined);
  assert.equal(existsSync(join(earlyCtx.runDir, "switch2", "ro-reboot-required.json")), false, "ro-root is before the point of no return: it must not claim a reboot is needed");
});

test("the holder retires only what is safe to retire", { timeout: 15_000 }, () => {
  const clean = { session: "s", cleanedUp: false, retainedMemory: { promoted: true, ready: true, canonical: true, zeroCountVerified: true } };
  const native = { ...clean, nativeRo: { worker: { joined: true } } };

  // No root-native-* ran: an ordinary clean retire.
  assert.deepEqual(decideShutdown({ report: clean, rebootMarkerPresent: false, ladderComplete: false, lastStage: null }), { action: "retire" });
  // The ladder finished at hen-start, so the donor was released at ro-activate.
  assert.deepEqual(decideShutdown({ report: native, rebootMarkerPresent: false, ladderComplete: true, lastStage: "hen-start" }), { action: "retire" });
  // Stopped at ro-launch: donor session and staged NSP are still live on the console.
  assert.equal(decideShutdown({ report: native, rebootMarkerPresent: false, ladderComplete: true, lastStage: "ro-launch" }).action, "abandon");
  // root-native-* ran and the ladder never completed.
  assert.equal(decideShutdown({ report: native, rebootMarkerPresent: false, ladderComplete: false, lastStage: null }).action, "abandon");
  // A boundary rung left the marker: nothing else matters.
  assert.equal(decideShutdown({ report: clean, rebootMarkerPresent: true, ladderComplete: true, lastStage: "hen-start" }).action, "abandon");
  // Placement is uncertain, so the acquisition cannot be reasoned about.
  assert.equal(decideShutdown({ report: { ...clean, placementUncertain: true }, rebootMarkerPresent: false, ladderComplete: false, lastStage: null }).action, "abandon");
  // A native worker that never joined is still running console-side.
  assert.equal(decideShutdown({ report: { ...clean, nativeRo: { worker: { joined: false } } }, rebootMarkerPresent: false, ladderComplete: true, lastStage: "hen-start" }).action, "abandon");
});

// The release is not in the repository (res/ is gitignored), so this one only runs once you have
// unpacked one into res/kaihen.
test("the kaiHEN release in res/kaihen enumerates and budgets the way a live run needs", { timeout: 15_000, skip: existsSync(KAIHEN_DIR) ? false : "res/kaihen is not present" }, () => {
  const files = sdcardFiles(KAIHEN_DIR);
  const targets = files.map((file) => file.target).sort();
  assert.equal(files.length, 17, "hen-stage transfers the release's sdcard/ tree; a live run moved 17 files");
  assert.ok(targets.includes("/hbmenu.nro"));
  assert.ok(targets.includes("/kaihen/bin/ro/main"), "ro-activate's ready variant launches this image");
  assert.ok(targets.includes("/kaihen/bin/hen/main"));
  // hen.cjs's replacedFiles: this release ships ounceshell in a folder, so the
  // old flat .nro must be deleted, not left shadowing it.
  assert.deepEqual(filesToDelete(files), ["/switch/ounceshell.nro"]);

  validateRoHostPreconditions(["ro-hold", "hen-stage", "hen-start"], { runDir: KAIHEN_DIR, henDir: KAIHEN_DIR, roVariant: "probe" });
});

test("host-only mistakes are refused before the holder acquires anything", { timeout: 15_000 }, () => {
  const stages: RungName[] = ["ro-hold", "hen-stage", "hen-start"];
  assert.throws(() => validateRoHostPreconditions(stages, { runDir: KAIHEN_DIR, roVariant: "probe" }), /requires a kaiHEN release directory/);
  assert.throws(() => validateRoHostPreconditions(stages, { runDir: KAIHEN_DIR, henDir: join(tmpdir(), "no-such-kaihen-release"), roVariant: "probe" }), /release directory is missing/);

  // An RO image over package.cjs's 0x40000 limit would fail at R6 — past the
  // point of no return, costing a reboot — so it has to fail here.
  const fake = mkdtempSync(join(tmpdir(), "sv-chain-ro-image-"));
  const image = join(fake, "main");
  writeFileSync(image, Buffer.alloc(0x40001));
  assert.throws(() => validateRoHostPreconditions(["ro-hold", "ro-package"], { runDir: fake, roImage: image }), /exceeds 0x40000/);

  // The bootstrap must fit the NRO text segment start-hen.cjs builds.
  const release = mkdtempSync(join(tmpdir(), "sv-chain-hen-"));
  mkdirSync(join(release, "sdcard"), { recursive: true });
  writeFileSync(join(release, "sdcard", "hbmenu.nro"), Buffer.alloc(16));
  writeFileSync(join(release, "bootstrap.bin"), Buffer.alloc(0xff81));
  assert.throws(() => validateRoHostPreconditions(["ro-hold", "hen-start"], { runDir: release, henDir: release, roVariant: "probe" }), /bootstrap\.bin size .* exceeds 0xff80/);
});

test("a client rung without ro-hold ahead of it is rejected", { timeout: 15_000 }, () => {
  assert.throws(() => validateRoStageOrder(["ro-retained", "ro-root"]), /ro-retained needs ro-hold earlier/);
  validateRoStageOrder(["ro-hold", "ro-retained", "ro-root"]);
  validateRoStageOrder(["ro-preflight"]);
});
