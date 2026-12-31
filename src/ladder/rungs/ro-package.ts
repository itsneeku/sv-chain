/**
 * R6 — ro-package: capture the real `ro` module's signed `main.npdm`, build a
 * two-file PFS0 around our own `main`, write it to the SD card through the
 * owned FS root and open it as a CodeFS.
 *
 * The signed NPDM is reused verbatim, which is what lets the replacement pass
 * policy with the real module's capabilities. Every byte is checked against
 * its own hash on both sides: the captured file against the console's
 * `sha256`, the staged package against the file we built, and each opened
 * entry against the source it came from.
 *
 * It is split from R8 on purpose: this is the slow, retryable
 * bulk-write half, and a lost race at R8 must not cost a re-upload.
 */
import { statSync } from "node:fs";
import { resolve } from "node:path";
import { runRoClientRung } from "../ro/client.ts";
import { check, CONTROLLER_FILE_CAPTURE_MS, controllerRequest, hashFile, isFileSync, readHoldReport, readJsonFile, resolveRoImage, roProofPath } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

/** `root-native-package-stage` writes a whole file in one controller request; the engine's deadline for it is the ordinary 60 s. */
const PACKAGE_STAGE_MS = 5 * 60_000;

/** `0x0400000000000037` — the `ro` system module. A firmware program id, not a title-specific one. */
const RO_TITLE_ID = "0x0400000000000037";

interface SmReply { readonly result?: number; readonly transport?: unknown; readonly moves?: readonly number[] }
interface CodeReply { readonly result?: number; readonly handle?: number; readonly directory?: unknown; readonly title?: unknown; readonly codeInfo?: unknown }
interface CaptureReply { readonly file?: string; readonly sha256?: string; readonly size?: number; readonly captured?: number }
interface StagedReply { readonly path?: string; readonly sha256?: string; readonly size?: number }
interface OpenedReply { readonly result?: number; readonly handle?: number; readonly root?: number; readonly entries?: ReadonlyArray<{ name: string; size: number; sha256: string }> }

export function runRoPackage(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-package", async ({ hold, memory, build }) => {
    const report = readHoldReport(hold);
    const sm = readJsonFile<{ report?: string; export?: { handle?: number } }>(roProofPath(ctx, hold, "-sm-proof.json"));
    const loader = readJsonFile<{ report?: string; verified?: boolean; copy?: { handle?: number } }>(roProofPath(ctx, hold, "-loader-root-copy.json"));
    check(sm.report && resolve(String(sm.report)) === memory.reportFile && sm.export?.handle, "SM proof belongs to another report");
    check(loader.report && resolve(String(loader.report)) === memory.reportFile && loader.verified === true && loader.copy?.handle, "Loader root copy proof is invalid");

    // pm:dmnt is opened through fsp-srv's SM client, never from the game: Violet's own SAC does not list it.
    const monitor = await controllerRequest<SmReply>(memory, { command: "root-native-sm-service", handle: sm.export.handle, name: "pm:dmnt" }, "ro-package: open pm:dmnt through fsp-srv's SM");
    check(monitor && !monitor.result && !monitor.transport && Array.isArray(monitor.moves) && monitor.moves.length === 1, `PM monitor did not open: ${JSON.stringify(monitor)}`);

    const code = await controllerRequest<CodeReply>(memory, { command: "root-native-code-open", handle: loader.copy.handle, title: RO_TITLE_ID }, "ro-package: open the stock RO CodeFS");
    check(code && !code.result && code.handle, `Native RO CodeFS did not open: ${JSON.stringify(code)}`);

    const capture = await controllerRequest<CaptureReply>(memory, { command: "root-native-file-capture", handle: code.handle, name: "main.npdm" }, "ro-package: capture main.npdm", CONTROLLER_FILE_CAPTURE_MS);
    check(
      capture && capture.file && capture.sha256 && capture.size! > 0 && capture.captured === capture.size && hashFile(capture.file) === capture.sha256,
      `main.npdm capture failed: ${JSON.stringify({ file: capture?.file, size: capture?.size, captured: capture?.captured })}`,
    );

    const payloadFile = resolveRoImage(ctx);
    check(isFileSync(payloadFile), `RO payload image is missing: ${payloadFile}`);
    const packageFile = roProofPath(ctx, hold, "-ro-exefs.nsp");
    const built = await (ctx.requireRun("./switch2/ro/package-build.cjs") as { build: (payload: string, npdm: string, out: string) => Promise<{ file: string; size: number }> }).build(payloadFile, capture.file!, packageFile);
    check(built.file === packageFile && built.size > 0, "PFS0 package build failed");

    const root = report.ownedRoot?.clones?.[0];
    check(Number.isInteger(root), "Owned FS root for the RO package is missing");
    const staged = await controllerRequest<StagedReply>(memory, { command: "root-native-package-stage", root, kind: "ro", source: packageFile }, "ro-package: stage the PFS0 to SD", PACKAGE_STAGE_MS);
    const packageSha = hashFile(packageFile);
    check(
      staged.path === "@Sdcard:/kaihen/bin/ro/exefs.nsp" && staged.sha256 === packageSha && staged.size === built.size,
      `RO package staging differs: ${JSON.stringify(staged)}`,
    );

    const opened = await controllerRequest<OpenedReply>(memory, { command: "root-native-package-open", root, kind: "ro", selectDonor: true }, "ro-package: open the staged package as a CodeFS");
    check(opened && !opened.result && Array.isArray(opened.entries) && opened.entries.length === 2, `RO package did not expose its ExeFS files: ${JSON.stringify(opened)}`);

    const expected = new Map([
      ["main", hashFile(payloadFile)],
      ["main.npdm", hashFile(capture.file!)],
    ]);
    const files = opened.entries!.map((entry) => ({
      ...entry,
      verified: entry.sha256 === expected.get(entry.name) && entry.size === (entry.name === "main" ? statSync(payloadFile).size : statSync(capture.file!).size),
    }));
    check(
      files.map((file) => file.name).sort().join(",") === "main,main.npdm" && files.every((file) => file.verified),
      "RO package entries did not verify",
    );

    const fresh = readHoldReport(hold);
    check(fresh.nativeRo?.donor?.handle === opened.handle && fresh.nativeRo?.donor?.root === opened.root, "RO package donor was not recorded in the held report");

    build.detail["pmMonitor"] = { result: monitor.result, moves: monitor.moves };
    build.detail["codeFs"] = { handle: code.handle, directory: code.directory ?? null, title: code.title, codeInfo: code.codeInfo ?? null };
    build.detail["policy"] = { file: capture.file, size: capture.size, sha256: capture.sha256 };
    build.detail["payload"] = { file: payloadFile, size: statSync(payloadFile).size, sha256: expected.get("main") };
    build.detail["package"] = { file: built.file, size: built.size, sha256: packageSha, staged };
    build.detail["opened"] = { handle: opened.handle, root: opened.root, entries: files };
    build.detail["donor"] = { handle: opened.handle, root: opened.root, files: files.map((file) => file.name) };
    console.log(
      `ro-package: main.npdm captured ${capture.size} B sha256=${capture.sha256!.slice(0, 16)}... package=${built.size} B sha256=${packageSha.slice(0, 16)}...` +
        ` entries=main,main.npdm verified donor=0x${Number(opened.handle).toString(16)}`,
    );
  });
}
