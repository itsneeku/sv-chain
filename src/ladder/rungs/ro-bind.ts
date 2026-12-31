/**
 * R7 — ro-bind: bind and type the Loader-side sessions so the fast gate has
 * something to swap.
 *
 * The proof must say `codeAdapterValidation === 'fast-loader-gate'` and
 * describe the *same* donor object the held report recorded — handle, root,
 * and a raw row of exactly 0x30 bytes with a 0x40-byte header. Comparing the
 * live values rather than the engine's constants is the point.
 */
import { resolve } from "node:path";
import { deadline } from "../../log.ts";
import { runRoClientRung } from "../ro/client.ts";
import { check, readHoldReport, readJsonFile, roProofPath, type RoMemory } from "../ro/support.ts";
import type { RungContext, RungResult } from "../types.ts";

const BIND_MS = 5 * 60_000;

interface BoundRow { readonly address: number; readonly domain: number; readonly state: unknown; readonly wait: unknown; readonly receive: unknown; readonly tag: unknown }
interface Bound {
  readonly rows?: readonly BoundRow[];
  readonly waiters?: readonly unknown[];
  readonly files?: { types?: string; binding?: string };
}
interface TypesProof {
  readonly session?: string;
  readonly report?: string;
  readonly codeAdapterValidation?: string;
  readonly rows?: ReadonlyArray<{ name: string; handle: number; root: number; entry: number; domain: number; metadata: number; vptr: number; raw: string; header: string }>;
}

export function runRoBind(ctx: RungContext): Promise<RungResult> {
  return runRoClientRung(ctx, "ro-bind", async ({ hold, memory, build }) => {
    const report = readHoldReport(hold);
    const donor = report.nativeRo?.donor;
    check(
      donor && Number.isInteger(donor.handle) && Number.isInteger(donor.root) && donor.mount === "package" && donor.kind === "ro" && donor.ready === true,
      "RO package donor is missing from the held report",
    );

    const bindSessions = ctx.requireRun("./switch2/ro/bind-sessions.cjs") as { main: (memory: RoMemory, donor: unknown, artifacts: null) => Promise<Bound> };
    const bound = await deadline(bindSessions.main(memory, donor, null), BIND_MS, "ro-bind: bind the Loader-side sessions");
    check(
      bound && Array.isArray(bound.rows) && bound.rows.length === 2 && new Set(bound.rows.map((row) => row.domain)).size === 2,
      "Server bindings are not unique",
    );

    const typesFile = bound.files?.types ?? roProofPath(ctx, hold, "-filesystem-types.json");
    const bindingFile = bound.files?.binding ?? roProofPath(ctx, hold, "-bound-sessions.json");
    const types = readJsonFile<TypesProof>(typesFile);
    const typeRows = types.rows;
    const donorRow = Array.isArray(typeRows) && typeRows.length === 1 ? typeRows[0]! : null;

    check(types.session === hold.session && types.report && resolve(String(types.report)) === memory.reportFile, "Loader session typing proof belongs to another session/report");
    check(
      types.codeAdapterValidation === "fast-loader-gate" &&
        donorRow !== null &&
        donorRow.name === "donor" &&
        donorRow.handle === donor.handle &&
        donorRow.root === donor.root &&
        Number.isSafeInteger(donorRow.entry) && donorRow.entry > 0 &&
        Number.isSafeInteger(donorRow.domain) && donorRow.domain > 0 &&
        Number.isSafeInteger(donorRow.metadata) && donorRow.metadata > 0 &&
        Number.isSafeInteger(donorRow.vptr) && donorRow.vptr > 0 &&
        typeof donorRow.raw === "string" && donorRow.raw.length === 0x30 * 2 &&
        typeof donorRow.header === "string" && donorRow.header.length === 0x40 * 2,
      `Loader session typing differs: ${JSON.stringify({
        codeAdapterValidation: types.codeAdapterValidation,
        row: donorRow && { name: donorRow.name, handle: donorRow.handle, root: donorRow.root, entry: donorRow.entry, domain: donorRow.domain, metadata: donorRow.metadata, vptr: donorRow.vptr, rawLength: donorRow.raw?.length, headerLength: donorRow.header?.length },
        donor: { handle: donor.handle, root: donor.root },
      })}`,
    );

    build.detail["binding"] = {
      file: bindingFile,
      count: bound.rows!.length,
      rows: bound.rows!.map((row) => ({ address: row.address, domain: row.domain, state: row.state, wait: row.wait, receive: row.receive, tag: row.tag })),
    };
    build.detail["types"] = { file: typesFile, codeAdapterValidation: types.codeAdapterValidation, rows: types.rows };
    console.log(`ro-bind: codeAdapterValidation=${types.codeAdapterValidation} rows=${bound.rows!.length} bindingFile=${bindingFile}`);
  });
}
