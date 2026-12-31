/**
 * The missing middle: scan for a console's Union Circle, authenticate and join it with
 * `@sv-chain/ldn`'s `StaNetwork` (already-proven code, untouched here), then run `GuestSession` to a
 * seat. This is the one place that strings radio, ldn and pia together into a live join — nothing
 * else in the tree did, before this package.
 */
import {
  ADVERTISE_NAME,
  APP_VERSION,
  GAME_KEY,
  KeyDerivation,
  LDN_PROTOCOL,
  PLATFORM,
  StaNetwork,
  scanNetworks,
  userPassword,
  PASSPHRASE,
  type ConnectNetworkParam,
  type NetworkInfo,
} from '../ldn/index.ts';
import { pia6 } from '../pia/index.ts';
import type { Type9Entry } from '../entry/index.ts';
import { BoundaryError, CleanError, TransientError } from '../engine/index.ts';
import { deadline, trace } from '../log.ts';
import { Esp32Station, type RadioDriver } from '../radio/index.ts';
import { DEFAULT_COMM_IDS, selectTarget, UNION_CIRCLE_SCENE } from './discovery.ts';
import { GuestSession, type SeatInfo } from './guestSession.ts';
import { exchangeLeakRecords, type ExchangeLeakRecordsOptions } from './leakSession.ts';
import { bootstrapWorker, type BootstrapWorkerOptions, type BootstrapWorkerResult } from './bootstrapSession.ts';
import { sendIdentity } from './identity.ts';

/** How long to wait for the console's game channel before giving up on sending our identity. */
const IDENTITY_WAIT_MS = 10_000;

export interface JoinOptions {
  /** prod.keys, as `@sv-chain/ldn`'s `KeyDerivation` reads them (`aes_kek_generation_source` etc). */
  keys: ReadonlyMap<string, Uint8Array>;
  channels?: readonly number[];
  dwellMs?: number;
  sceneId?: number;
  commIds?: readonly bigint[];
  /** A link code to look for; "" (default) joins any open lobby. */
  code?: string;
  /** Per-attempt budget for association + authentication + reaching a seat. */
  connectTimeoutMs?: number;
  /** How many scan-and-join attempts to make before giving up (each scan failure is `Transient`). */
  scanAttempts?: number;
  /** Send the 44 identity records once seated, so the console shows a player. Default true. */
  sendIdentityRecords?: boolean;
  /**
   * Which phy to join through, e.g. `phy1`. Default: the driver's own first one.
   *
   * It has to be sayable. Plug in a USB adapter and the machine has two phys, the internal card
   * is usually still `phy0`, and without this the run would silently take the internal one —
   * pokeldn resolves its adapter by driver *and* USB id for exactly this reason, so "a Pi's
   * internal radio that became phy0 is never selected". `sv-chain doctor` lists the names.
   */
  phy?: string;
  /**
   * Called as the join proceeds, so a caller can show progress. A join can take
   * minutes across its attempts, and silence is indistinguishable from a hang.
   * The library never prints; the CLI passes a printer.
   */
  onProgress?: (event: JoinProgress) => void;
  signal?: AbortSignal;
}

export type JoinProgress =
  | { readonly step: 'attempt'; readonly attempt: number; readonly of: number }
  | { readonly step: 'scanning'; readonly channels: readonly number[] }
  | { readonly step: 'scanned'; readonly found: number }
  | { readonly step: 'target'; readonly ssid: string; readonly channel: number; readonly participants: number }
  | { readonly step: 'associating' }
  | { readonly step: 'authenticating' }
  | { readonly step: 'associated'; readonly ourIp: string; readonly hostIp: string }
  | { readonly step: 'seating' }
  | { readonly step: 'seated' }
  | { readonly step: 'identity' }
  | { readonly step: 'identityFailed'; readonly reason: string }
  | { readonly step: 'retrying'; readonly attempt: number; readonly reason: string };

export interface SeatedSession {
  readonly seat: SeatInfo;
  readonly network: NetworkInfo;
  /** A reliable 0x7c channel message on `port` (the port-2 leak rides on this). */
  sendChannel(port: number, payload: Uint8Array): Promise<number>;
  /** Subscribe to decoded application-data payloads on one (protocol, port). */
  onRecord(protocol: number, port: number, handler: (body: Uint8Array) => void): () => void;
  /** Bug 1: send the forged type-6/type-3 and collect the type-9 replies. Satisfies `@sv-chain/cli`'s `LeakSession`. */
  exchangeLeakRecords(options?: ExchangeLeakRecordsOptions): Promise<readonly Type9Entry[]>;
  /**
   * Bug 2 + the 11-ACK bootstrap over this seat: stands up the resident worker
   * and returns the handoff plus the live UDP transport the ladder reuses. The
   * seat already knows our and the console's LDN addresses, so the caller only
   * supplies `main_base` (from the leak) and any port/timing overrides.
   */
  bootstrapWorker(options: Omit<BootstrapWorkerOptions, 'pcIp' | 'consoleIp'>): Promise<BootstrapWorkerResult>;
  close(): Promise<void>;
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function withTimeout<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new TransientError(`${what} timed out after ${ms} ms`)), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

/**
 * Scans for a Union Circle lobby, joins it and runs the Pia session to a seat. Every failure up to
 * and including a failed seat is `Transient`: the right response to a failed join is to rescan
 * and retry — in a live run the first attempt failed and the second succeeded. Cleans up its station on every exit path, including success only when the caller later
 * calls `close()` on the result.
 */
export async function joinUnionCircle(driver: RadioDriver, options: JoinOptions): Promise<SeatedSession> {
  const {
    keys,
    channels = [1, 6, 11],
    dwellMs = 350,
    sceneId = UNION_CIRCLE_SCENE,
    commIds = DEFAULT_COMM_IDS,
    code = '',
    connectTimeoutMs = 8000,
    scanAttempts = 20,
    sendIdentityRecords = true,
    phy,
    onProgress: onProgressOption = () => {},
    signal,
  } = options;
  // Feeds `onProgress` into the run's trace as well as the caller's own hook: a join can take
  // minutes across its attempts, and the file needs the same progress a printed console does.
  const onProgress = (event: JoinProgress): void => {
    trace({ rec: 'join', ...event });
    onProgressOption(event);
  };

  const keyDerivation = new KeyDerivation(keys, LDN_PROTOCOL);
  const protocols = new Map([[LDN_PROTOCOL, keyDerivation]]);

  let lastError: unknown;
  for (let attempt = 0; attempt < scanAttempts; attempt++) {
    if (signal?.aborted) throw new CleanError('join aborted by caller');

    onProgress({ step: 'attempt', attempt: attempt + 1, of: scanAttempts });
    const station = await driver.openStation({ ...(phy ? { phy } : {}), ...(signal ? { signal } : {}) });
    let staNetwork: StaNetwork | undefined;
    let guest: GuestSession | undefined;
    try {
      onProgress({ step: 'scanning', channels });
      const networks = await scanNetworks(station, protocols, signal ? { channels, dwellMs, signal } : { channels, dwellMs });
      onProgress({ step: 'scanned', found: networks.length });
      const target = selectTarget(networks, { commIds, sceneId, code });
      if (!target) throw new TransientError(`no scene ${sceneId} lobby among ${networks.length} scanned network(s)`);
      onProgress({
        step: 'target',
        ssid: Buffer.from(target.ssid).toString('hex'),
        channel: target.channel,
        participants: target.participants.length,
      });

      const param: ConnectNetworkParam = {
        network: target,
        // The 64-byte PASSPHRASE, which is what LDN key derivation is keyed on
        // (the reference passes sv.PASSPHRASE here). `userPassword(code)` is a
        // different thing entirely: the 16-byte link-code mask that goes in the
        // advertisement. Deriving from it yields keys the host cannot read, so it
        // ignores every frame we send and drops us about 700 ms later.
        password: PASSPHRASE,
        name: new TextEncoder().encode(ADVERTISE_NAME),
        appVersion: APP_VERSION,
        platform: PLATFORM,
        // The console requires it: with this off, authentication comes back
        // status 6, AUTH_CHALLENGE_FAILURE. The reference's ConnectNetworkParam
        // defaults it to true and never overrides it.
        enableChallenge: true,
        deviceId: 0n,
        clientRandom: randomBytes(16),
        keys,
        dev: false,
        overrides: {},
      };
      // 802.11 association first, then LDN authentication on top of it. The reference
      // splits these the same way (`wlan.connect_network` yields an associated station,
      // and only then does `STANetwork.start()` authenticate): `StaNetwork` reads
      // `station.address`, which does not exist until the station vif is associated.
      onProgress({ step: 'associating' });
      // The SSID on the air is the ASCII HEX TEXT of the 16-byte network id, not the id
      // itself: the reference associates with `network.ssid.hex()`. Passing the raw bytes
      // names a network that is not being beaconed, and the association is rejected.
      const ssidOnAir = new TextEncoder().encode(
        Array.from(target.ssid, (b) => b.toString(16).padStart(2, '0')).join(''),
      );
      await withTimeout(
        // No bssid on purpose: see AssociateOptions.bssid. `target.address` is the
        // advertisement's sender, not the network's BSSID.
        station.associate({ ssid: ssidOnAir, channel: target.channel }),
        connectTimeoutMs,
        'association',
      );

      staNetwork = new StaNetwork(station, param, keyDerivation);
      onProgress({ step: 'authenticating' });
      await withTimeout(staNetwork.start(), connectTimeoutMs, 'authentication');

      const network = staNetwork.info();
      const hostParticipant = network.participants[0];
      const ourParticipant = staNetwork.participant();
      if (!hostParticipant) throw new TransientError('joined network has no host participant');

      // `Station.frames()` has one consumer (`@sv-chain/radio`'s own `AsyncQueue` docs: "one consumer
      // iterates"): `StaNetwork`'s background `dispatchFrames()` loop would otherwise keep pulling
      // frames out from under `GuestSession`'s own loop, each silently stealing roughly half of
      // every frame from here on (measured: with both running, `GuestSession` saw only the frames
      // `StaNetwork` happened not to grab first). `StaNetwork` has given us everything it has
      // (the joined network, our address) — the Pia session below replaces it as the frame reader.
      await staNetwork.close();
      staNetwork = undefined;

      onProgress({ step: 'associated', ourIp: ourParticipant.ipAddress, hostIp: hostParticipant.ipAddress });
      const piaKeys = pia6.sessionKeys(network.ssid, GAME_KEY);
      const session = new GuestSession(station, piaKeys, hostParticipant.ipAddress, hostParticipant.macAddress, ourParticipant.ipAddress, station.address);
      guest = session;
      session.start();
      onProgress({ step: 'seating' });
      const seat = await session.waitSeated(connectTimeoutMs);
      onProgress({ step: 'seated' });

      // A seat is a protocol state; the console only draws a player once it has our
      // identity. Send it unless the caller opted out.
      if (sendIdentityRecords) {
        try {
          // The reference waits a flat 0.44 s here, but the capture shows what
          // that delay is standing in for: the console opens the game channel at
          // +0.089 s, and the identity follows it. Wait for that, so a slow
          // console is waited out and a fast one is not sat on.
          await deadline(session.gameChannelOpen, IDENTITY_WAIT_MS, "the console's game channel, before sending our identity");
          await sendIdentity(session);
          onProgress({ step: 'identity' });
        } catch (error) {
          // Not fatal: everything above this works without it, so report and carry on.
          onProgress({ step: 'identityFailed', reason: error instanceof Error ? error.message : String(error) });
        }
      }

      let closed = false;
      return {
        seat,
        network,
        sendChannel: (port, payload) => session.sendChannel(port, payload),
        onRecord: (protocol, port, handler) => session.onRecord(protocol, port, handler),
        exchangeLeakRecords: (exchangeOptions) => exchangeLeakRecords(session, exchangeOptions),
        bootstrapWorker: (bootOptions) =>
          bootstrapWorker(session, {
            ...bootOptions,
            pcIp: ourParticipant.ipAddress,
            consoleIp: hostParticipant.ipAddress,
            // The ESP32 board has no host interface to bind a kernel socket to, so the worker's
            // plain-UDP leg rides the board (ETH_TX/RX_ETH) instead. The Linux path leaves this
            // unset and binds a socket, exactly as before.
            ...(station instanceof Esp32Station
              ? { openTransport: (p) => Promise.resolve(station.openLoopTransport(p)) }
              : {}),
          }),
        close: async () => {
          if (closed) return;
          closed = true;
          await session.close().catch(() => {});
          await station.disassociate().catch(() => {});
          await station.close();
        },
      };
    } catch (err) {
      lastError = err;
      onProgress({
        step: 'retrying',
        attempt: attempt + 1,
        reason: err instanceof Error ? err.message : String(err),
      });
      await guest?.close().catch(() => {});
      await staNetwork?.close().catch(() => {});
      await station.disassociate().catch(() => {});
      await station.close().catch(() => {});
      if (err instanceof BoundaryError) throw err;
      continue;
    }
  }
  throw lastError instanceof Error ? new TransientError(`no seat after ${scanAttempts} attempt(s): ${lastError.message}`) : new TransientError(`no seat after ${scanAttempts} attempt(s)`);
}
