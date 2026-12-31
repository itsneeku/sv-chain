// The joining (STATION) side of a live LDN session, ported from kinnay's LDN library
// (`ldn/__init__.py`'s STANetwork). APNetwork (hosting) is dropped: PC-hosting does not work
// on the Intel card this was built against.
//
// Seam notes (the frozen @sv-chain/radio Station interface has no exact equivalent for some of
// what the Python Interface/Station classes did at the nl80211 level):
//  - `set_authorized()` (marking the peer authorized once auth succeeds) has no counterpart;
//    installing the CCMP data key via `setCcmpKey()` is treated as the point that subsumes it.
//  - `add_neighbor`/`remove_neighbor` (kernel ARP table entries) have no counterpart and need
//    none: IP/UDP is built in userspace above this seam, so there is no kernel neighbor
//    table to maintain. `configureAddress()` covers what remains (assigning our own address).
//  - Python told an Action-frame-carried advertisement apart from a control-port custom frame
//    by which nl80211 event delivered it; `Station.frames()` yields one shape (`InboundFrame`)
//    for everything on ETH_P_LDN, so this code tells them apart the same way the wire format
//    itself does: an advertisement's payload starts with the 0x7F vendor-specific category byte,
//    a custom (authentication/disconnect) frame starts directly with the Nintendo OUI.
//  - trio's nursery/cancel-scope cancellation is replaced throughout by AbortController/AbortSignal
//    and a small internal async queue.
import { ETH_P_LDN, type Station, type InboundFrame } from '../radio/index.ts';
import { macEquals, WLAN_CIPHER_SUITE_CCMP, type MacAddress } from '../wire/index.ts';
import { decodeAdvertisementFrame, type AdvertisementFrame } from './advertisement.ts';
import {
  AuthenticationError,
  decodeAuthenticationFrame,
  encodeAuthenticationFrame,
  emptyAuthenticationRequest,
  newAuthenticationFrame,
  type AuthenticationRequest,
} from './authentication.ts';
import { encodeChallengeRequest, emptyChallengeRequest } from './challenge.ts';
import { decodeDisconnectFrame } from './disconnect.ts';
import type { KeyDerivation } from './key-derivation.ts';
import { DISCONNECT_CONNECTION_LOST, type ParticipantInfo } from './network.ts';
import { checkConnectNetworkParam, isSameNetwork, type ConnectNetworkParam, type NetworkInfo } from './network-info.ts';

export type StaEvent =
  | { kind: 'disconnect'; reason: number }
  | { kind: 'join'; index: number; participant: ParticipantInfo }
  | { kind: 'leave'; index: number; participant: ParticipantInfo }
  | { kind: 'applicationDataChanged'; oldData: Uint8Array; newData: Uint8Array }
  | { kind: 'acceptPolicyChanged'; oldPolicy: number; newPolicy: number };

export class ConnectionError extends Error {}

/** A tiny unbounded async queue: trio's memory channel has no Node equivalent. */
class AsyncQueue<T> {
  private readonly items: T[] = [];
  private readonly waiters: Array<(result: IteratorResult<T>) => void> = [];
  private error: Error | undefined;
  private closed = false;

  put(value: T): void {
    if (this.closed) return;
    const waiter = this.waiters.shift();
    if (waiter) waiter({ value, done: false });
    else this.items.push(value);
  }

  /** Ends the queue; pending and future `get()` calls reject (or, with no error, reject quietly). */
  close(error?: Error): void {
    if (this.closed) return;
    this.closed = true;
    this.error = error;
    for (const waiter of this.waiters.splice(0)) waiter({ value: undefined as never, done: true });
  }

  get(signal?: AbortSignal): Promise<T> {
    const item = this.items.shift();
    if (item !== undefined) return Promise.resolve(item);
    if (this.closed) return Promise.reject(this.error ?? new Error('Queue closed'));

    return new Promise((resolve, reject) => {
      const waiter = (result: IteratorResult<T>): void => {
        if (result.done) reject(this.error ?? new Error('Queue closed'));
        else resolve(result.value);
      };
      this.waiters.push(waiter);

      signal?.addEventListener(
        'abort',
        () => {
          const index = this.waiters.indexOf(waiter);
          if (index >= 0) this.waiters.splice(index, 1);
          reject(new Error('Aborted'));
        },
        { once: true },
      );
    });
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function randomUint64(): bigint {
  const hi = BigInt(Math.floor(Math.random() * 0x100000000));
  const lo = BigInt(Math.floor(Math.random() * 0x100000000));
  return (hi << 32n) | lo;
}

function isAdvertisementPayload(payload: Uint8Array): boolean {
  return payload.length > 0 && payload[0] === 0x7f;
}

export class StaNetwork {
  private readonly station: Station;
  private readonly param: ConnectNetworkParam;
  private readonly keyDerivation: KeyDerivation;

  private network: NetworkInfo;
  private participantId = 0;
  private networkId = 0;

  private readonly events = new AsyncQueue<StaEvent>();
  private readonly advertisements = new AsyncQueue<NetworkInfo>();
  private eventLoop: Promise<void> | undefined;
  private readonly abort = new AbortController();
  private dispatchLoop: Promise<void> | undefined;
  private monitorLoop: Promise<void> | undefined;

  constructor(station: Station, param: ConnectNetworkParam, keyDerivation: KeyDerivation) {
    checkConnectNetworkParam(param);
    this.station = station;
    this.param = param;
    this.keyDerivation = keyDerivation;
    this.network = param.network;
  }

  info(): NetworkInfo {
    return this.network;
  }

  participant(): ParticipantInfo {
    return this.network.participants[this.participantId]!;
  }

  broadcastAddress(): string {
    return `169.254.${this.networkId}.255`;
  }

  nextEvent(): Promise<StaEvent> {
    return this.events.get();
  }

  /** Authenticates, joins the network and starts the background dispatcher. Call `close()` when done. */
  async start(): Promise<void> {
    // Keys first, then authenticate. The data key comes from the advertisement's
    // serverRandom, which the scan already gave us, so it is known before any
    // exchange with the host — and the reference installs it immediately after
    // CONNECT for that reason. Authenticating first means our frames go out
    // unprotected and the host's protected frames cannot be read, and the console
    // disassociates us about 700 ms in.
    await this.installKeys();
    await this.authenticate();
    // Open the controlled port. Until the station is authorized, mac80211 drops
    // ordinary data frames both ways, so the host's network update — the one that
    // assigns our address — never arrives and initializeNetwork times out. The
    // reference issues SET_STATION with AUTHORIZED immediately after the auth frame.
    await this.station.setAuthorized();
    this.dispatchLoop = this.dispatchFrames();
    this.eventLoop = this.dispatchEvents();
    await this.initializeNetwork();
    this.monitorLoop = this.monitorNetwork();
  }

  async close(): Promise<void> {
    this.abort.abort();
    await this.dispatchLoop;
    await this.monitorLoop;
  }

  // --- Authentication --------------------------------------------------

  private async authenticate(): Promise<void> {
    const request: AuthenticationRequest = {
      ...emptyAuthenticationRequest(),
      username: this.param.name,
      appVersion: this.param.appVersion,
      platform: this.param.platform,
    };

    if (this.param.enableChallenge) {
      const challenge = {
        ...emptyChallengeRequest(),
        token: this.network.challenge,
        nonce: randomUint64(),
        deviceId: this.param.deviceId,
      };
      request.challenge = encodeChallengeRequest(challenge, this.keyDerivation.challengeKey(this.param.dev));
    }

    const frame = {
      ...newAuthenticationFrame(),
      version: this.network.version,
      statusCode: 0,
      networkId: {
        localCommunicationId: this.network.localCommunicationId,
        sceneId: this.network.sceneId,
        ssid: this.network.ssid,
      },
      serverRandom: this.network.serverRandom,
      clientRandom: this.param.clientRandom,
      payload: request,
    };
    const encoded = encodeAuthenticationFrame(frame, this.keyDerivation, this.network.protocol);

    for (let attempt = 0; attempt < 3; attempt++) {
      // Address the host the CONNECT reply named, not the advertisement's sender:
      // the advertisement arrives in a vendor ACTION frame whose source need not be
      // the station we just associated with.
      await this.station.send({
        source: this.station.address,
        target: this.station.hostAddress ?? this.network.address,
        etherType: ETH_P_LDN,
        payload: encoded,
      });

      const accepted = await this.readFramesFor(700, (inbound) => {
        if (inbound.etherType !== ETH_P_LDN || isAdvertisementPayload(inbound.payload)) return undefined;
        return this.checkAuthenticationResponse(inbound.source, inbound.payload) ? true : undefined;
      });
      if (accepted) return;
    }
    throw new ConnectionError('Authentication timeout (password may be wrong)');
  }

  private checkAuthenticationResponse(address: MacAddress, data: Uint8Array): boolean {
    if (!macEquals(address, this.network.address)) return false;

    let frame;
    try {
      frame = decodeAuthenticationFrame(data, this.keyDerivation, this.network.protocol);
    } catch {
      return false;
    }
    if (frame.payload.kind !== 'response') return false;
    if (frame.networkId.localCommunicationId !== this.network.localCommunicationId) return false;
    if (frame.networkId.sceneId !== this.network.sceneId) return false;
    if (!bytesEqual(frame.networkId.ssid, this.network.ssid)) return false;
    if (!bytesEqual(frame.serverRandom, this.network.serverRandom)) return false;
    if (!bytesEqual(frame.clientRandom, this.param.clientRandom)) return false;

    if (frame.statusCode !== 0) throw new AuthenticationError(frame.statusCode);
    return true;
  }

  /** Reads frames for up to `timeoutMs`, returning the first value `check` returns, or undefined on timeout. */
  private async readFramesFor<T>(timeoutMs: number, check: (inbound: InboundFrame) => T | undefined): Promise<T | undefined> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      for await (const inbound of this.station.frames(controller.signal)) {
        const result = check(inbound);
        if (result !== undefined) return result;
      }
      throw new ConnectionError('Station was disassociated');
    } catch (err) {
      if (controller.signal.aborted) return undefined;
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  // --- Background dispatch ----------------------------------------------

  /**
   * The advertisement — which is what carries the host's participant list, and so our
   * own address — arrives as an 802.11 ACTION frame, not over the control port. The
   * driver surfaces those on `events()`, a different stream from `frames()`, so a loop
   * over `frames()` alone never sees a single advertisement and initializeNetwork waits
   * forever. The reference handles both in one `_process_events` loop.
   */
  private async dispatchEvents(): Promise<void> {
    try {
      for await (const event of this.station.events(this.abort.signal)) {
        if (event.kind === 'disassociated') {
          const err = new ConnectionError('Station was disassociated');
          this.events.close(err);
          this.advertisements.close(err);
          return;
        }
        if (event.kind !== 'action') continue;
        if (!macEquals(event.from, this.network.address)) continue;
        if (!isAdvertisementPayload(event.body)) continue;
        this.publishAdvertisement(event.body);
      }
    } catch {
      // The stream ends when the station closes; nothing to report.
    }
  }

  private async dispatchFrames(): Promise<void> {
    let faulted = false;
    try {
      for await (const inbound of this.station.frames(this.abort.signal)) {
        if (inbound.etherType !== ETH_P_LDN) continue;

        if (isAdvertisementPayload(inbound.payload)) {
          if (!macEquals(inbound.source, this.network.address)) continue;

          this.publishAdvertisement(inbound.payload);
          continue;
        } else {
          try {
            const disconnect = decodeDisconnectFrame(inbound.payload);
            this.events.put({ kind: 'disconnect', reason: disconnect.reason });
          } catch {
            continue;
          }
        }
      }
    } finally {
      if (!faulted && !this.abort.signal.aborted) {
        this.events.put({ kind: 'disconnect', reason: DISCONNECT_CONNECTION_LOST });
      }
      if (!faulted) this.advertisements.close();
    }
  }

  /** Decode one advertisement and publish it, whichever stream carried it. */
  private publishAdvertisement(payload: Uint8Array): void {
    let frame: AdvertisementFrame;
          try {
            frame = decodeAdvertisementFrame(payload, this.keyDerivation, this.network.protocol);
          } catch {
            return;
          }

          const info: NetworkInfo = {
            ...this.network,
            localCommunicationId: frame.networkId.localCommunicationId,
            sceneId: frame.networkId.sceneId,
            ssid: frame.networkId.ssid,
            version: frame.version,
            serverRandom: frame.payload.serverRandom,
            securityMode: frame.payload.securityMode,
            appVersion: frame.payload.appVersion,
            acceptPolicy: frame.payload.stationAcceptPolicy,
            maxParticipants: frame.payload.maxParticipants,
            numParticipants: frame.payload.numParticipants,
            participants: frame.payload.participants,
            applicationData: frame.payload.applicationData,
            challenge: frame.payload.challenge,
            nonce: frame.nonce,
          };

          if (!isSameNetwork(this.network, info)) {
            const err = new ConnectionError('Received incompatible advertisement frame from host');
            this.events.close(err);
            this.advertisements.close(err);
            return;
          }
          this.advertisements.put(info);
  }


  private async initializeNetwork(): Promise<void> {
    const result = await this.waitForNetwork(1000);
    if (!result) {
      await this.useScannedAddressing();
      return;
    }
    const [network, index] = result;

    this.network = network;
    this.networkId = Number(network.participants[0]!.ipAddress.split('.')[2]);
    this.participantId = index;

    const localAddress = network.participants[index]!.ipAddress;
    const broadcastAddress = `169.254.${this.networkId}.255`;
    await this.station.configureAddress({ address: localAddress, broadcast: broadcastAddress, prefixLength: 24 });
    for (const participant of network.participants) {
      if (participant.connected) await this.station.addNeighbor(participant.ipAddress, participant.macAddress);
    }
  }

  /**
   * iwlwifi filters the broadcast advertisement ACTION frame in station mode, so no
   * network update ever arrives and the wait above is expected to time out on this
   * card — we measured exactly zero action frames across a run. The scan already told
   * us the host's address, and the assignment is positional, so take 169.254.<n>.2 and
   * carry on. This is the reference's own fallback, and one of the three iwlwifi fixes;
   * without it the join fails on hardware that is working fine.
   */
  private async useScannedAddressing(): Promise<void> {
    const host = this.network.participants[0];
    const hostIp = host?.ipAddress ?? '';
    if (!hostIp.startsWith('169.254.')) {
      throw new ConnectionError('Failed to obtain IP address after joining network (timeout)');
    }

    const octet = Number(hostIp.split('.')[2]);
    const ourIp = `169.254.${octet}.2`;
    const broadcastAddress = `169.254.${octet}.255`;
    this.networkId = octet;
    this.participantId = 1;

    const me: ParticipantInfo = {
      ...this.network.participants[1]!,
      ipAddress: ourIp,
      macAddress: this.station.address,
      connected: true,
      name: this.param.name,
      appVersion: this.param.appVersion,
      platform: this.param.platform,
    };
    this.network = {
      ...this.network,
      participants: this.network.participants.map((p, i) => (i === 1 ? me : p)),
    };

    await this.station.configureAddress({ address: ourIp, broadcast: broadcastAddress, prefixLength: 24 });
    if (host?.connected) await this.station.addNeighbor(hostIp, host.macAddress);
  }

  /**
   * Index 0 carries direct frames, index 1 broadcast frames — the reference installs
   * both, and the console's session traffic is broadcast, so omitting the group key
   * leaves every one of its frames undecryptable.
   */
  private async installKeys(): Promise<void> {
    const dataKey = this.param.overrides.dataKey ?? this.keyDerivation.deriveDataKey(this.network.serverRandom, this.param.password);
    await this.station.setKey({ data: dataKey, index: 0, cipher: WLAN_CIPHER_SUITE_CCMP, type: 'pairwise' });
    await this.station.setKey({ data: dataKey, index: 1, cipher: WLAN_CIPHER_SUITE_CCMP, type: 'group' });
  }

  private async waitForNetwork(timeoutMs: number): Promise<[NetworkInfo, number] | undefined> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) return undefined;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), remaining);
      let network: NetworkInfo;
      try {
        network = await this.advertisements.get(controller.signal);
      } catch {
        return undefined;
      } finally {
        clearTimeout(timer);
      }

      const index = network.participants.findIndex((p) => macEquals(p.macAddress, this.station.address));
      if (index >= 0) return [network, index];
    }
  }

  private async monitorNetwork(): Promise<void> {
    for (;;) {
      let network: NetworkInfo;
      try {
        network = await this.advertisements.get();
      } catch {
        return;
      }

      if (network.acceptPolicy !== this.network.acceptPolicy) {
        this.events.put({ kind: 'acceptPolicyChanged', oldPolicy: this.network.acceptPolicy, newPolicy: network.acceptPolicy });
      }
      if (!bytesEqual(network.applicationData, this.network.applicationData)) {
        this.events.put({ kind: 'applicationDataChanged', oldData: this.network.applicationData, newData: network.applicationData });
      }

      for (let i = 0; i < 8; i++) {
        const prev = this.network.participants[i]!;
        const next = network.participants[i]!;
        if (prev.connected && !macEquals(prev.macAddress, next.macAddress)) {
          this.events.put({ kind: 'leave', index: i, participant: prev });
        }
      }
      for (let i = 0; i < 8; i++) {
        const prev = this.network.participants[i]!;
        const next = network.participants[i]!;
        if (next.connected && !macEquals(prev.macAddress, next.macAddress)) {
          this.events.put({ kind: 'join', index: i, participant: next });
        }
      }

      this.network = network;
    }
  }
}
