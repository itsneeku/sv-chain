/**
 * `sv-chain run` — drive the implemented ladder rungs against the real frozen
 * engine. Two modes:
 *
 * - `offline-mock`: a self-contained demonstration (real engine, TS
 *   `MockConsole`) — the collapse of the whole offline-qualify-style gate
 *   into one command, usable with no hardware.
 * - `live`: drives the real rungs against an already-bootstrapped resident
 *   worker, given its arena pointer and UDP endpoint. This package does NOT
 *   perform the leak (bug 1), overflow (bug 2) or the 11-ACK bootstrap itself
 *   — that orchestration (join the console, run `@sv-chain/entry`'s bootstrap
 *   sequence over a live `@sv-chain/radio`/`@sv-chain/pia` channel) does not exist as
 *   a callable helper yet, the same gap as `leak.ts`.
 *   `sv-chain run --live` therefore starts from a worker someone else's tooling
 *   already stood up, not from a cold console.
 */
import { ConsoleExchange, MockConsole, NodeUdpTransport, type UdpTransport } from "../engine/index.ts";
import { farewellOutcome, ladderSucceeded, runLadder, setupRunFolder, showFarewell, type FarewellNative, type LadderOptions, type RungName, type RungResult } from "../ladder/index.ts";

/** The qualification order through stage2. `save-space`/`setup-accounting` are diagnostics, not on the critical path — pass `--stage` explicitly for those. */
export const DEFAULT_STAGES: readonly RungName[] = ["inspect-mounts", "session", "resident-core", "worker-pool", "scratch-preflight", "stage2"];
/**
 * What `--offline-mock` runs by default: the rungs the `MockConsole` really
 * models, each one end to end at its live size.
 *
 * `scratch-preflight` and `stage2` are deliberately not here. Both talk to
 * the console's own `nn::fs` service over CMIF — `svcSendSyncRequest` with
 * OpenDirectory/ReadDirectory, handle transfer and receive buffers
 * (`switch2/memory/scratch-preflight-plan.cjs`) — so running them offline
 * needs a filesystem service behind that socket, not more of the call
 * machinery the mock already has. Ask for them with `--stage` and the mock
 * will say plainly which call it has no model for; a mock that answered them
 * with canned replies would pass while proving nothing.
 */
export const OFFLINE_MOCK_STAGES: readonly RungName[] = ["inspect-mounts", "session", "resident-core", "worker-pool"];

export interface Addresses {
  readonly P: number;
  readonly main: number;
  readonly sdk: number;
}

/** `--loader-window N`: how many plain loader-B chunks may be in flight at once. Omitted = the exchange's own default (4); 1 = stop-and-wait. */
export interface DriveOptions {
  readonly loaderWindow?: number;
  /** `--force-close`: on a run that reached kaiHEN, also close the game after the ":3" dialog. Opt-in; see `src/ladder/farewell.ts`. The dialog itself (":3" or ":(") always runs, flag or not. */
  readonly forceClose?: boolean;
}

async function driveLadder(
  addresses: Addresses,
  transport: UdpTransport,
  consolePort: number,
  stages: readonly RungName[],
  ladderOptions: LadderOptions = {},
  driveOptions: DriveOptions = {},
): Promise<RungResult[]> {
  const exchange = new ConsoleExchange({
    P: addresses.P,
    main: addresses.main,
    sdk: addresses.sdk,
    transport,
    consolePort,
    ...(driveOptions.loaderWindow === undefined ? {} : { loaderWindow: driveOptions.loaderWindow }),
  });
  const runFolder = await setupRunFolder({ addresses: { scratch: addresses.P, main: addresses.main, sdk: addresses.sdk }, exchange });
  // The folder is kept on ANY kind of failure, so it stays `false` until the very last thing
  // this function does: a failed rung, a throw from `runLadder`, *or* a throw from the farewell
  // below all leave it `false` and `close()` keeps the folder. (A signal or an uncaught error
  // skips the `finally` entirely, which keeps the folder too.)
  let succeeded = false;
  try {
    const results = await runLadder(stages, runFolder, ladderOptions);
    const passed = ladderSucceeded(stages, results);
    const outcome = farewellOutcome(results, stages);
    if (outcome) {
      // A ":3"/":(" dialog always; a force-close too, only on success and only
      // with `--force-close`. Driven over the same worker the ladder used; it
      // must not take down the run folder's engine before it finishes, so it
      // goes before `close()`. A force-close kills the worker, so the
      // engine/exchange teardown in `close()` tolerating a dead connection is
      // expected.
      await showFarewell(runFolder.engine.native as FarewellNative, { sdk: addresses.sdk, scratch: addresses.P }, outcome, driveOptions.forceClose ?? false);
    }
    succeeded = passed;
    return results;
  } finally {
    await runFolder.close(succeeded);
  }
}

export interface OfflineMockResult {
  readonly results: readonly RungResult[];
  readonly mock: MockConsole;
}

export async function runOfflineMock(addresses: Addresses, stages: readonly RungName[] = OFFLINE_MOCK_STAGES, ladderOptions: LadderOptions = {}, driveOptions: DriveOptions = {}): Promise<OfflineMockResult> {
  const mock = await MockConsole.start({ P: addresses.P, main: addresses.main, sdk: addresses.sdk });
  const transport = await NodeUdpTransport.bind({ remoteAddress: "127.0.0.1", remotePort: mock.port });
  try {
    const results = await driveLadder(addresses, transport, mock.port, stages, ladderOptions, driveOptions);
    return { results, mock };
  } finally {
    await mock.close();
  }
}

export interface LiveWorkerEndpoint {
  readonly host: string;
  readonly port: number;
  readonly localPort?: number;
}

export async function runLive(
  addresses: Addresses,
  worker: LiveWorkerEndpoint,
  stages: readonly RungName[] = DEFAULT_STAGES,
  ladderOptions: LadderOptions = {},
  driveOptions: DriveOptions = {},
): Promise<RungResult[]> {
  const bindOptions: { remoteAddress: string; remotePort: number; localPort?: number } = { remoteAddress: worker.host, remotePort: worker.port };
  if (worker.localPort !== undefined) bindOptions.localPort = worker.localPort;
  const transport = await NodeUdpTransport.bind(bindOptions);
  return driveLadder(addresses, transport, worker.port, stages, ladderOptions, driveOptions);
}

/**
 * Drive the ladder over a transport someone else already bound — the cold-boot
 * path reuses the bootstrap's own socket (bound to our LDN reply port, aimed at
 * the console's loop port) so nothing is rebound between standing the worker up
 * and talking to it. `consolePort` is the worker's loop port, the same remote
 * the transport sends to. The caller owns and closes the transport.
 */
export async function runLiveWithTransport(
  addresses: Addresses,
  transport: UdpTransport,
  consolePort: number,
  stages: readonly RungName[] = DEFAULT_STAGES,
  ladderOptions: LadderOptions = {},
  driveOptions: DriveOptions = {},
): Promise<RungResult[]> {
  return driveLadder(addresses, transport, consolePort, stages, ladderOptions, driveOptions);
}
