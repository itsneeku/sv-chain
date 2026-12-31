#!/usr/bin/env node
/**
 * `sv-chain` — one command in place of the two-terminal procedure.
 */
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { runLeak } from "./leak.ts";
import { DEFAULT_HEN_DIR, DEFAULT_KEYS_PATH, resolveHenDir, resolveKeysPath } from "./paths.ts";
import { DEFAULT_STAGES, OFFLINE_MOCK_STAGES, runLive, runLiveWithTransport, runOfflineMock } from "./run.ts";
import type { LadderOptions, RungName, RungProgress, RungResult } from "../ladder/index.ts";
import type { Type9Entry } from "../entry/index.ts";
import { trace, tracePath } from "../log.ts";

/** Prints a join's progress to stderr; shared by `leak --live` and `serve --live`. */
function printJoinProgress(e: import("../session/index.ts").JoinProgress): void {
  switch (e.step) {
    case "attempt": console.error(`\nattempt ${e.attempt}/${e.of}`); break;
    case "scanning": console.error(`  scanning channels ${e.channels.join(", ")}`); break;
    case "scanned": console.error(`  saw ${e.found} network(s)`); break;
    case "target": console.error(`  lobby ssid=${e.ssid} channel=${e.channel} players=${e.participants}`); break;
    case "associating": console.error("  associating"); break;
    case "authenticating": console.error("  authenticating"); break;
    case "associated": console.error(`  associated: us ${e.ourIp}, host ${e.hostIp}`); break;
    case "seating": console.error("  waiting for a seat"); break;
    case "seated": console.error("  SEATED"); break;
    case "identity": console.error("  identity sent (the console can now show a player)"); break;
    case "identityFailed": console.error(`  identity not sent: ${e.reason}`); break;
    case "retrying": console.error(`  attempt ${e.attempt} failed: ${e.reason}`); break;
  }
}

function usage(): string {
  return `Usage (each command is also an npm script: \`npm run doctor -- --phy phy1\`):

  sv-chain doctor [--phy NAME] [--channels 1,6,11] [--no-station] [--json]
  sv-chain leak --input FILE
  sv-chain leak --live [--keys PATH] [--hold]
  sv-chain run --offline-mock [--main HEX] [--sdk HEX] [--arena HEX] [--stage inspect-mounts,session]
  sv-chain run --live --host IP --port PORT --main HEX --sdk HEX --arena HEX [--stage ...]
  sv-chain serve --live [--keys PATH] [--loop-port N] [--reply-port N] [--stage ...]
                 [--hen-dir DIR] [--ro-image PATH] [--ro-variant probe|ready]

  --keys PATH         prod.keys. Default ${DEFAULT_KEYS_PATH} (or SV_CHAIN_KEYS).
  --hen-dir DIR       the kaiHEN release. Default ${DEFAULT_HEN_DIR}.
  --loader-window N   loader-B chunks in flight at once (default 4; 1 = stop-and-wait).
                      Works with run and serve.
  --force-close       after a run that reached kaiHEN, close the game once the ":3"
                      dialog is shown. Opt-in. The dialog itself (":3" on success, ":("
                      on failure) always shows, flag or not. Works with run and serve.
  --keep-shared-files stage only kaiHEN's own /kaihen/**, leaving /hbmenu.nro,
                      /switch/hpak.nro and /switch/ounceshell/ounceshell.nro as they
                      are (and skipping the delete of the old ounceshell.nro). Off by
                      default: the release ships those because kaiHEN needs matching
                      versions. Only for someone managing their own hbmenu.

Neither default is in the repository; both are yours to drop in.

Radio (doctor, leak --live, serve --live):
  --radio linux            this machine's wifi card, through nl80211 (the default)
  --radio esp32 --port P   an external ESP32 board on serial port P, e.g. /dev/ttyACM0.
                           Never run against a board; expect it not to work yet.
  --phy NAME               which wifi card, e.g. phy1. Default: the first one, which with a
                           USB adapter plugged in is usually still the internal card.
                           \`sv-chain doctor\` lists the names and their drivers.

doctor:
  --no-station        skip the station-path probe (it creates a station interface and issues
                      one CONNECT to an SSID that does not exist; it joins nothing).
  --json              the raw report instead of the plain-language one.

Through npm, put \`--\` before the flags: \`npm run doctor -- --phy phy1\`. Without it npm
takes the flags for itself and the command never sees them. npm says so for most of
them ("Unknown cli config"); for \`--json\`, which is also one of npm's own settings, it
says nothing at all.
`;
}

function flag(args: string[], name: string): string | undefined {
  const index = args.indexOf(`--${name}`);
  return index === -1 ? undefined : args[index + 1];
}

function has(args: string[], name: string): boolean {
  return args.includes(`--${name}`);
}

/**
 * Resolves on the first Ctrl+C.
 *
 * `@sv-chain/log` installs its own SIGINT handler that flushes the trace and then
 * calls `process.exit`, which would cut the run off before we leave the lobby
 * and delete our vif — and a vif left behind fails the next run. So
 * the hold takes the signal over: the other handlers are set aside and put back
 * once we have it, which also means a second Ctrl+C during the teardown exits
 * the way it normally would.
 */
function untilInterrupted(): Promise<void> {
  return new Promise((resolve) => {
    const existing = process.listeners("SIGINT");
    process.removeAllListeners("SIGINT");
    process.once("SIGINT", () => {
      for (const listener of existing) process.on("SIGINT", listener as () => void);
      resolve();
    });
  });
}

/**
 * Opens the radio the run asked for. `--radio linux` (the default) is the live-proven path and is
 * untouched by this; `--radio esp32 --port /dev/ttyACM0` goes to an external board instead.
 *
 * The ESP32 driver has never run on hardware — there is no board — so it is opt-in and says so.
 */
async function openRadio(args: string[]): Promise<import("../radio/index.ts").RadioDriver> {
  const kind = flag(args, "radio") ?? "linux";
  const radio = await import("../radio/index.ts");
  if (kind === "linux") return radio.LinuxRadioDriver.open();
  if (kind === "esp32") {
    const path = flag(args, "port");
    if (!path) throw new Error("--radio esp32 needs --port /dev/ttyACM0");
    console.error("note: the esp32 radio backend has never been run against a board. If it fails, that is expected.");
    return radio.Esp32RadioDriver.open({ path });
  }
  throw new Error(`--radio must be linux or esp32, not ${kind}`);
}

/**
 * `--phy phy1` picks which wifi card to join through; without it the driver takes its own first.
 *
 * It has to be sayable once a USB adapter is in the machine: there are then two phys, the
 * internal card is usually still `phy0`, and the run would quietly use that one. `sv-chain doctor`
 * lists the names and drivers. A phy means nothing to a board, so saying both is a mistake
 * worth naming rather than ignoring.
 */
function phyOption(args: string[]): { phy?: string } {
  const phy = flag(args, "phy");
  if (!phy) return {};
  if ((flag(args, "radio") ?? "linux") !== "linux") {
    throw new Error("--phy selects a wifi card and only applies to --radio linux");
  }
  return { phy };
}

function hexOrDefault(args: string[], name: string, fallback: number): number {
  const value = flag(args, name);
  return value === undefined ? fallback : Number(value);
}

/**
 * The RO/kaiHEN options the RO ladder needs. Without these the ladder falls back to the engine's
 * own 4.7 KB probe payload with `variant: "probe"` — every rung passes and kaiHEN is never
 * reached. `--hen-dir` alone is enough (the runbook passes only that): the image is derived from
 * the release, which in turn selects the `ready` variant.
 */
/** Prints each rung as it runs, so a long rung is visibly working rather than silent. */
function printRungProgress(started: number) {
  return (e: RungProgress): void => {
    const at = `${((Date.now() - started) / 1000).toFixed(0)}s`.padStart(4);
    if (e.event === "start") process.stderr.write(`  ${at}  ${String(e.index + 1).padStart(2)}/${e.of} ${e.stage} …`);
    else process.stderr.write(` ${e.verdict} ${((e.ms ?? 0) / 1000).toFixed(1)}s${e.error ? ` — ${e.error}` : ""}\n`);
  };
}

/**
 * The ladder's own summary. The full result is thousands of lines of JSON, which is the right
 * thing to keep in the capture file and the wrong thing to read on a terminal.
 */
function printLadderSummary(results: readonly RungResult[], started: number): void {
  console.error(`\nladder: ${results.filter((r) => r.passed).length}/${results.length} passed in ${((Date.now() - started) / 1000).toFixed(1)}s`);
  for (const r of results) {
    const detail = r.detail as { stage2Attempts?: unknown[]; pid?: string } | undefined;
    const attempts = detail?.stage2Attempts?.length;
    const notes = [
      attempts && attempts > 1 ? `${attempts} attempts` : null,
      detail?.pid ? `HEN PID ${detail.pid}` : null,
      r.error ? r.error : null,
    ].filter(Boolean);
    console.error(
      `  ${r.passed ? "PASS" : "FAIL"}  ${String(r.stage).padEnd(18)} ${`${((r.timing?.totalMs ?? 0) / 1000).toFixed(1)}s`.padStart(7)}` +
        (notes.length ? `   ${notes.join("; ")}` : ""),
    );
  }
  const hint = ladderHint(results);
  if (hint) console.error(`\n${hint}`);
}

/**
 * Turn the rung results into one plain-language line about what happened and what to do next.
 * Reads only the signals the rungs actually set: `detail.pid` (kaiHEN started), `detail.rebootRequired`
 * and `threadsRetained` (the engine's own reboot verdict), and the known terminal error strings.
 * Returns null when there is nothing useful to add.
 */
function ladderHint(results: readonly RungResult[]): string | null {
  const failed = results.find((r) => !r.passed);
  if (!failed) {
    const hen = results.find((r) => (r.detail as { pid?: string } | undefined)?.pid);
    return hen
      ? `kaiHEN is running (PID ${(hen.detail as { pid?: string }).pid}). Hold R while opening a game to reach hbmenu. Reboot the console before the next run.`
      : null;
  }

  const detail = failed.detail as { rebootRequired?: boolean } | undefined;
  const error = failed.error ?? "";
  // The engine asks for a reboot two ways: a boundary rung (ro-fs-bootstrap onward) that failed, or
  // an RO cache that is already written — which is exactly the state a still-running kaiHEN or an
  // earlier run that got this far leaves behind.
  const rebootNeeded = detail?.rebootRequired === true || failed.threadsRetained === true;
  const roStateUsed = /clean alias|ambiguous cache state/i.test(error);

  if (rebootNeeded || roStateUsed) {
    const why = roStateUsed
      ? "The console's RO state is already in use — this is what you see if kaiHEN is still running, or a previous run reached this far."
      : `${failed.stage} failed past the point of no return.`;
    return `${why}\nReboot the console, host a fresh Union Circle, then run again.`;
  }
  if (/allocator activity crossed|interference/i.test(error)) {
    return `${failed.stage} hit allocator interference (the game allocating mid-measurement). It usually clears on a retry — run again, ideally right after a reboot with the player standing still.`;
  }
  if (/not seated|status 10|no seat|seat/i.test(error)) {
    return `${failed.stage} could not take a seat. Rebuild the Union Circle (a lobby is good for one seat) and run again.`;
  }
  return `${failed.stage} failed. The run folder was kept (path printed above) — its report has the details.`;
}

/**
 * The rungs that read the kaiHEN release. Without it they silently fall back to the engine's own
 * 4.7 KB probe payload: every rung PASSes and kaiHEN is never reached. So when one of
 * these is on the list the release has to be there, and we say so here rather than at R6 or R10.
 */
const RUNGS_NEEDING_HEN_RELEASE: ReadonlySet<string> = new Set(["ro-package", "ro-activate", "hen-stage", "hen-start"]);

async function roOptions(args: string[], stages: readonly RungName[]): Promise<NonNullable<LadderOptions["ro"]>> {
  const henFlag = flag(args, "hen-dir");
  const needsRelease = stages.some((s) => RUNGS_NEEDING_HEN_RELEASE.has(s));
  // Named, or needed: check it. Neither, and the default happens to be there: use it anyway.
  const henDir = henFlag !== undefined || needsRelease
    ? resolveHenDir(henFlag)
    : existsSync(DEFAULT_HEN_DIR) ? DEFAULT_HEN_DIR : undefined;
  const roImage = flag(args, "ro-image");
  const roVariant = flag(args, "ro-variant");
  if (roVariant !== undefined && roVariant !== "probe" && roVariant !== "ready") {
    throw new Error(`--ro-variant must be probe or ready, not ${roVariant}`);
  }
  const keepSharedFiles = has(args, "keep-shared-files");
  const ro = {
    ...(henDir ? { henDir } : {}),
    ...(roImage ? { roImage } : {}),
    ...(roVariant ? { roVariant: roVariant as "probe" | "ready" } : {}),
    ...(keepSharedFiles ? { keepSharedFiles: true } : {}),
  };

  // Here, not inside the ladder. `validateRoHostPreconditions` runs these same checks, but it
  // runs after the join, the leak and the worker bootstrap — so a release with no `sdcard/`,
  // an oversized `bootstrap.bin` or a wrapper directory left by the unzip used to cost a
  // lobby, and a lobby is good for one seat. None of it needs a console, so none of it waits
  // for one. The ladder still checks again; see `preconditions.ts`.
  const needsStage = stages.includes("hen-stage" as RungName);
  const needsStart = stages.includes("hen-start" as RungName);
  if (henDir && (needsStage || needsStart)) {
    const { validateHenRelease, releasePlanLines } = await import("../ladder/index.ts");
    const release = validateHenRelease(henDir, { stage: needsStage, start: needsStart }, ro);
    // What the run will do to the SD card, before the radio opens — so before `ro-hold`,
    // which is where the reboot boundary begins.
    if (needsStage) console.error(`\n${releasePlanLines(release, ro).join("\n")}\n`);
  }
  return ro;
}

/**
 * `--loader-window N`. Parsed and rejected before the radio is ever opened: a
 * lobby is good for one seat, so a typo here must not cost one.
 */
export function loaderWindowOption(args: string[]): { loaderWindow?: number } {
  if (!has(args, "loader-window")) return {};
  const value = flag(args, "loader-window");
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`--loader-window must be a whole number >= 1 (1 = stop-and-wait), not ${value === undefined ? "a missing value" : JSON.stringify(value)}`);
  }
  return { loaderWindow: n };
}

/** The post-run drive options: `--loader-window N` and `--force-close`. Parsed up front, before the radio opens. */
export function driveOptions(args: string[]): { loaderWindow?: number; forceClose?: boolean } {
  return { ...loaderWindowOption(args), ...(has(args, "force-close") ? { forceClose: true } : {}) };
}

function stageList(args: string[]): RungName[] | undefined {
  const value = flag(args, "stage");
  if (value === undefined) return undefined;
  return value.split(",").map((s) => s.trim()) as RungName[];
}

async function loadLeakEntries(path: string): Promise<Type9Entry[]> {
  const raw = JSON.parse(await readFile(path, "utf8")) as Array<{ key: number; tag: number; id: string }>;
  return raw.map((e) => ({ key: e.key, tag: e.tag, id: BigInt(e.id) }));
}

async function main(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  // Guarantees a trace file for every invocation, even one that never touches the radio or a
  // live join — the first call anywhere opens it; this just makes sure that happens up front.
  trace({ rec: "cli", command: command ?? "(none)", args });
  if (!command || command === "--help" || command === "-h" || command === "help") {
    console.log(usage());
    return command ? 0 : 1;
  }
  console.error(`(trace: ${tracePath()})`);

  if (command === "doctor") {
    // Lazy: @sv-chain/radio's FFI binding has nothing to do with `leak`/`run`, and
    // loading it eagerly for every command prints a startup warning for no
    // reason.
    const { runDoctor, formatDoctorReport } = await import("./doctor.ts");
    const phy = flag(args, "phy");
    const channelsFlag = flag(args, "channels");
    const channels = channelsFlag ? channelsFlag.split(",").map(Number) : undefined;
    const radioKind = flag(args, "radio");
    if (radioKind !== undefined && radioKind !== "linux" && radioKind !== "esp32") {
      console.error(`--radio must be linux or esp32, not ${radioKind}`);
      return 1;
    }
    const port = flag(args, "port");
    const report = await runDoctor({
      ...(phy ? { phy } : {}),
      ...(channels ? { channels } : {}),
      ...(radioKind ? { radio: radioKind } : {}),
      ...(port ? { port } : {}),
      ...(has(args, "no-station") ? { station: false } : {}),
      ...(flag(args, "hen-dir") ? { henDir: flag(args, "hen-dir")! } : {}),
    });
    console.log(has(args, "json") ? JSON.stringify(report, null, 2) : formatDoctorReport(report));
    // Non-zero when the card was actually ruled out, so a script can act on it. An
    // inconclusive step is not a failure: see `station-probe.ts` for why several of them
    // cannot be settled without a console.
    return report.station?.steps.some((s) => s.verdict === "failed") ? 1 : 0;
  }

  if (command === "leak") {
    const input = flag(args, "input");
    const live = has(args, "live");
    const hold = has(args, "hold");
    if (!input && !live) {
      console.error("sv-chain leak --input FILE   (replay a saved capture)");
      console.error("sv-chain leak --live [--keys PATH] [--phy phy0] [--hold]   (join a lobby and leak)");
      return 1;
    }
    if (input && live) {
      // `npm run leak` already carries `--live --hold`, so appending `--input` lands here
      // rather than quietly taking the live path and ignoring the file.
      console.error("sv-chain leak takes --input or --live, not both. To replay a capture: npm run cli -- leak --input FILE");
      return 1;
    }

    let result;
    if (live) {
      // Before the radio opens: a lobby is good for one seat.
      const keysPath = resolveKeysPath(flag(args, "keys"));
      // Imported here so the replay path stays usable without a radio present.
      const [{ loadProdKeys }, { joinUnionCircle }] = await Promise.all([
        import("./keys.ts"),
        import("../session/index.ts"),
      ]);
      const keys = await loadProdKeys(keysPath);
      const driver = await openRadio(args);
      let seated;
      try {
        seated = await joinUnionCircle(driver, { keys, onProgress: printJoinProgress, ...phyOption(args) });
        result = await runLeak({ session: seated });
        if (hold) {
          console.error(
            `\n${JSON.stringify(result, (_k, v) => (typeof v === "bigint" ? `0x${v.toString(16)}` : v), 2)}`,
          );
          console.error("\nholding the seat — the console should be showing our player. Ctrl+C to leave.");
          await untilInterrupted();
          console.error("\nleaving the lobby");
        }
      } finally {
        // Always: a vif left behind fails the next run.
        await seated?.close().catch(() => {});
        await driver.close().catch(() => {});
      }
    } else {
      const entries = await loadLeakEntries(input!);
      result = await runLeak({ entries });
    }
    console.log(JSON.stringify(result, (_key, value) => (typeof value === "bigint" ? `0x${value.toString(16)}` : value), 2));
    return result.ok ? 0 : 1;
  }

  if (command === "run") {
    const main_ = hexOrDefault(args, "main", 0x7100000000);
    const sdk = hexOrDefault(args, "sdk", 0x7100600000);
    const arena = hexOrDefault(args, "arena", 0x2000000000);
    const requested = stageList(args);
    const drive = driveOptions(args);
    if (has(args, "offline-mock")) {
      const stages = requested ?? OFFLINE_MOCK_STAGES;
      const mockStarted = Date.now();
      console.error(`ladder: ${stages.length} rung(s) against the offline MockConsole`);
      const { results, mock } = await runOfflineMock({ P: arena, main: main_, sdk }, stages, { onRung: printRungProgress(mockStarted) }, drive);
      console.log(JSON.stringify(results, null, 2));
      const allPassed = results.length === stages.length && results.every((r) => r.passed);
      printLadderSummary(results, mockStarted);
      console.error(`${mock.stats.requestsExecuted} request(s) executed against the offline MockConsole.`);
      return allPassed ? 0 : 1;
    }
    if (has(args, "live")) {
      const stages = requested ?? DEFAULT_STAGES;
      const host = flag(args, "host");
      const port = flag(args, "port");
      if (!host || !port) {
        console.error("sv-chain run --live needs --host and --port (the already-bootstrapped resident worker's UDP endpoint).");
        return 1;
      }
      const results = await runLive({ P: arena, main: main_, sdk }, { host, port: Number(port) }, stages, { ro: await roOptions(args, stages) }, drive);
      console.log(JSON.stringify(results, null, 2));
      return results.length === stages.length && results.every((r) => r.passed) ? 0 : 1;
    }
    console.error("sv-chain run needs --offline-mock or --live (see --help).");
    return 1;
  }

  if (command === "serve") {
    // Cold console -> running ladder in one command: join the
    // Union Circle, leak the base (bug 1), stand up the resident worker (bug 2 +
    // the 11-ACK bootstrap), then drive the engine ladder over the worker's own
    // socket. The seat is held for the whole run by the session's background
    // loop; everything is torn down on exit so no vif or lobby is left behind.
    if (!has(args, "live")) {
      console.error("sv-chain serve needs --live (cold console -> running ladder).");
      return 1;
    }
    const keysPath = resolveKeysPath(flag(args, "keys"));
    const loopPortFlag = flag(args, "loop-port");
    const replyPortFlag = flag(args, "reply-port");
    const stages = stageList(args) ?? DEFAULT_STAGES;
    // Before the radio opens: a bad --ro-variant must not cost a seat, and a lobby is good for
    // one seat, so a typo here would mean rebuilding the Union Circle.
    const ro = await roOptions(args, stages);
    const drive = driveOptions(args);

    const [{ loadProdKeys }, { joinUnionCircle }] = await Promise.all([
      import("./keys.ts"),
      import("../session/index.ts"),
    ]);
    const keys = await loadProdKeys(keysPath);
    const driver = await openRadio(args);
    let seated: Awaited<ReturnType<typeof joinUnionCircle>> | undefined;
    try {
      seated = await joinUnionCircle(driver, { keys, onProgress: printJoinProgress, ...phyOption(args) });

      const leak = await runLeak({ session: seated });
      if (!leak.ok || leak.mainBase === null) {
        console.error(`\nleak did not confirm a base (${leak.replies} replies, ${leak.agreeing} agreeing); not standing up a worker.`);
        console.log(JSON.stringify(leak, (_k, v) => (typeof v === "bigint" ? `0x${v.toString(16)}` : v), 2));
        return 1;
      }
      console.error(`\nmain_base = 0x${leak.mainBase.toString(16)} (confirmed by ${leak.agreeing} id(s))`);

      console.error("\nstanding up the resident worker (bug 2 + 11-ACK bootstrap)");
      const { handoff, transport } = await seated.bootstrapWorker({
        mainBase: leak.mainBase,
        ...(loopPortFlag ? { loopPort: Number(loopPortFlag) } : {}),
        ...(replyPortFlag ? { replyPort: Number(replyPortFlag) } : {}),
        onProgress: (e) => console.error(`  bootstrap: ${e.step}${"index" in e ? ` ${e.index}/${e.of}` : ""}`),
      });
      try {
        console.error(
          `\nworker up: P=0x${handoff.pointer.toString(16)} sdk=0x${handoff.sdkBase.toString(16)} ` +
            `console=${handoff.consoleIp} loop_port=${handoff.loopPort} reply_port=${handoff.replyPort} ` +
            `image_crc=0x${handoff.imageCrc.toString(16)}`,
        );
        trace({ rec: "serve-handoff", mainBase: `0x${handoff.mainBase.toString(16)}`, sdkBase: `0x${handoff.sdkBase.toString(16)}`, pointer: `0x${handoff.pointer.toString(16)}`, loopPort: handoff.loopPort, replyPort: handoff.replyPort, consoleIp: handoff.consoleIp, pcIp: handoff.pcIp, imageCrc: handoff.imageCrc });

        const addresses = { P: Number(handoff.pointer), main: Number(handoff.mainBase), sdk: Number(handoff.sdkBase) };
        const ladderStarted = Date.now();
        console.error(`\nladder: ${stages.length} rung(s)`);
        const results = await runLiveWithTransport(addresses, transport, handoff.loopPort, stages, { ro, onRung: printRungProgress(ladderStarted) }, drive);
        console.log(JSON.stringify(results, null, 2));
        printLadderSummary(results, ladderStarted);
        return results.length === stages.length && results.every((r) => r.passed) ? 0 : 1;
      } finally {
        await transport.close().catch(() => {});
      }
    } finally {
      // Always: a vif left behind fails the next run.
      await seated?.close().catch(() => {});
      await driver.close().catch(() => {});
    }
  }

  console.error(`unknown command: ${command}\n\n${usage()}`);
  return 1;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  },
);
