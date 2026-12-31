/**
 * The file-system half of a ladder run: a
 * fresh run folder holding a copy of the frozen engine's `shared/` and
 * `switch2/` next to a `connection.json`, because the stage modules
 * (`inspect-mounts.cjs`, `session.cjs`, …) reach the native bridge only
 * through `shared/rpc.cjs`'s `require('../connection.json')` — a real file
 * read relative to that module's own location, not something that can be
 * injected. One run folder per ladder run keeps concurrent runs from
 * colliding on that file.
 */
import { createRequire } from "node:module";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { connectEngine, type ConsoleExchange, type EngineAddresses, type EngineHandle } from "../engine/index.ts";
import { trace } from "../log.ts";

const ENGINE_DIR = new URL("../../ns2jb/engine/", import.meta.url).pathname;
/** `sv-chain/logs/` — run folders live beside the traces, not in `/tmp`, so a failed run is still there to read. */
const LOGS_DIR = fileURLToPath(new URL("../../logs/", import.meta.url));

export interface RunFolderOptions {
  readonly addresses: EngineAddresses;
  readonly exchange: ConsoleExchange;
}

export interface RunFolder {
  readonly dir: string;
  /** `require()` rooted at the run folder — the same technique `ns2jb_stage.cjs` uses, reused via `createRequire` rather than reimplemented. */
  readonly requireRun: (relative: string) => unknown;
  /** `switch2/app/rpc.cjs`'s `live` — the validated addresses every stage module reads as `live.main`/`live.sdk`/`live.session`. */
  readonly live: Readonly<Record<string, unknown>>;
  readonly engine: EngineHandle;
  /** `succeeded` (default `true`) removes the folder; pass `false` to keep it for a failed run so there is something to read afterward. */
  close(succeeded?: boolean): Promise<void>;
}

/** Six characters from the alphabet `switch2/scratch-owners.cjs`'s session pattern allows. */
function randomSessionSuffix(): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const picks = new Uint8Array(6);
  crypto.getRandomValues(picks);
  return Array.from(picks, (n) => alphabet[n % alphabet.length]).join("");
}

/**
 * A fresh run folder in the layout the frozen engine expects.
 *
 * `switch2/scratch-owners.cjs` walks up from the run folder for a directory named `runs` and keeps
 * `.scratch-owners/owner-<session>.json` there, and it only accepts a session named `switch2-`
 * plus six alphanumerics. Its own run folders are `runs/switch2-XXXXXX/`, so mirror that under
 * `sv-chain/logs/` rather than writing into the frozen vendor tree. Without it, stage2 fails
 * with "Scratch owner is not inside the runs workspace" — after the five rungs before it have
 * already run on the console.
 *
 * The root is a fresh `mkdtemp`, so two runs never share one and a folder a crash left behind is
 * never reused.
 */
export async function makeRunFolderLocation(): Promise<{ root: string; session: string; dir: string }> {
  await mkdir(LOGS_DIR, { recursive: true });
  const root = await mkdtemp(join(LOGS_DIR, "ladder-"));
  const session = `switch2-${randomSessionSuffix()}`;
  const dir = join(root, "runs", session);
  await mkdir(dir, { recursive: true });
  return { root, session, dir };
}

export async function setupRunFolder(options: RunFolderOptions): Promise<RunFolder> {
  const engine = await connectEngine({ addresses: options.addresses, exchange: options.exchange });
  const bridge = await engine.startBridge();
  const { root, session, dir } = await makeRunFolderLocation();
  await writeFile(join(dir, "connection.json"), JSON.stringify({ port: bridge.port, addresses: { ...engine.addresses, session, target: "switch2" } }));
  for (const name of ["shared", "switch2"]) {
    await cp(join(ENGINE_DIR, name), join(dir, name), { recursive: true });
  }
  const requireRun_ = createRequire(`${dir}/`);
  const live = (requireRun_("./switch2/app/rpc.cjs") as { live: Record<string, unknown> }).live;
  return {
    dir,
    requireRun: (relative: string) => requireRun_(relative),
    live,
    engine,
    async close(succeeded = true) {
      await bridge.close();
      await engine.close();
      if (succeeded) {
        await rm(root, { recursive: true, force: true });
        return;
      }
      console.log(`run folder kept (failed run): ${root}`);
      trace({ rec: "run-folder-kept", root });
    },
  };
}
