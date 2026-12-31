/**
 * The ONE platform seam.
 *
 * Everything above this file (wire, ldn, pia, rop, entry, serve, engine, ladder)
 * is pure TypeScript with no OS or hardware calls, so it is identical on Linux,
 * Android, Windows and macOS. Only a driver changes per platform:
 *
 *   linux   nl80211 + AF_PACKET, via `node:ffi` straight to libc (no privileged helper
 *           process — see `ffi-socket-provider.ts`; needs CAP_NET_ADMIN/CAP_NET_RAW)
 *   esp32   an external board over USB-serial or BLE  (Android's path; no root)
 *   replay  a recorded capture, for offline tests
 *
 * The seam sits where pokeldn's own `ldn.wlan` factory sits, because that is the
 * level both a kernel driver and the ESP32 firmware can already serve: the driver
 * does scan / associate / CCMP, and hands LDN authentication frames and data
 * frames up. Authentication itself, key derivation and everything above stay in
 * `@sv-chain/ldn`, so no driver ever needs prod.keys or protocol knowledge.
 *
 * IP and UDP are built in userspace above this seam, never by the host kernel.
 * That is forced anyway: on iwlwifi the kernel never delivers LDN's link-local
 * traffic to a socket, and an external board has no host kernel path at all.
 *
 * (`Station.configureAddress` below currently contradicts this paragraph — see its own
 * comment. That is a flagged, open question, not an oversight.)
 */

export type MacAddress = Uint8Array & { readonly length: 6 };

/**
 * Facts that are not knowable from nl80211 queries alone — only from watching what actually
 * happened on the air. Absent fields mean "not measured yet", never "false": do not treat a
 * missing `monitorTx` as "monitor TX doesn't work", only as "nothing has tried yet".
 */
export interface MeasuredCapabilities {
  /** Whether a monitor-mode TX this driver attempted actually reached the air. */
  monitorTx?: boolean;
  /** Whether hardware decrypt leaves the Protected bit, CCMP header and MIC in place. */
  hwCcmpDecrypt?: boolean;
}

export interface RadioCapabilities {
  /**
   * The quirks this driver turns on for this card, by name. Each name is read back by
   * `LinuxStation.hasQuirk` to decide real behaviour, and reported by `sv-chain doctor`.
   * See `quirks.ts` for what each one does.
   */
  quirks: readonly string[];
  /** Present once something has actually measured these; see `MeasuredCapabilities`. */
  measured?: MeasuredCapabilities;
}

/** One 802.11 information element, in the order the frame carried it. */
export interface InformationElement {
  readonly id: number;
  readonly bytes: Uint8Array;
}

export interface ScanResult {
  bssid: MacAddress;
  ssid: Uint8Array;
  channel: number;
  /**
   * Every information element, in the order the frame carried them — duplicates included.
   * A list, not a map keyed by id: LDN advertisements routinely carry several vendor-specific
   * elements (id 221), and a map would silently keep only the first.
   *
   * An Action frame (what LDN's own advertisement rides on — category + OUI + payload, not a
   * tagged element at all) reports its whole body here as one synthesized element under
   * `WLAN_EID_VENDOR_SPECIFIC` (221), matching `@sv-chain/ldn`'s own (already-coded) convention
   * in `scanner.ts` rather than inventing a separate field for it.
   */
  elements: readonly InformationElement[];
  signal?: number;
}

export interface AssociateOptions {
  /**
   * Optional, and normally omitted. The reference associates by SSID and frequency
   * alone and learns the host's address from the CONNECT reply. Pinning a BSSID here
   * only works if you have the AP's real address — an LDN advertisement arrives in a
   * vendor ACTION frame whose source is not necessarily that, and naming the wrong one
   * makes mac80211 try to associate with a station that is not an AP.
   */
  bssid?: MacAddress;
  ssid: Uint8Array;
  channel: number;
  /** Information elements the LDN layer wants in the association request (see `ScanResult.elements` for why this is an ordered list, not a Map). */
  elements?: readonly InformationElement[];
}

/** A frame the driver could not interpret, tagged by EtherType. */
export interface InboundFrame {
  source: MacAddress;
  target: MacAddress;
  etherType: number;
  payload: Uint8Array;
}

/**
 * Added by the Linux driver (D2: extend, don't break; correctness, not taste). Without this,
 * a mid-run disassociation just makes `frames()` go quiet — indistinguishable from "nothing
 * arrived yet" — and the ladder's error classification (Transient/Clean/Boundary) depends on
 * telling those apart from an ordinary idle link.
 */
export type StationEvent =
  | { kind: 'disassociated'; reason: number | undefined }
  | { kind: 'action'; from: MacAddress; frequency: number | undefined; body: Uint8Array };

export type KeyType = 'pairwise' | 'group';

/**
 * Added by the Linux driver (D2: extend, don't break; correctness, not taste). Replaces
 * `setCcmpKey(key, keyIndex)`, which could not express what `NL80211_CMD_NEW_KEY` actually
 * needs: LDN installs both a pairwise key (needs the peer's MAC) and a group key (needs
 * none), nl80211 wants the cipher suite explicitly rather than assuming CCMP, and a sequence
 * counter is sometimes required. `cipher` is a `WLAN_CIPHER_SUITE_*` value (e.g. CCMP is
 * `0x000FAC04`), the same number nl80211 itself uses — no new vocabulary to learn.
 */
export interface SetKeyOptions {
  data: Uint8Array;
  index: number;
  cipher: number;
  type: KeyType;
  /** Required when `type` is `'pairwise'`. */
  peer?: MacAddress;
  seq?: Uint8Array;
}

export interface Station extends AsyncDisposable {
  readonly address: MacAddress;
  /**
   * The host's address as the CONNECT reply reported it, once associated.
   *
   * This is the address to talk to. It is not necessarily the sender of the LDN
   * advertisement, which arrives in a vendor ACTION frame, so code that targets
   * the advertisement's source can end up addressing the wrong station.
   */
  readonly hostAddress: MacAddress | undefined;
  readonly capabilities: RadioCapabilities;

  scan(options: { channels: readonly number[]; dwellMs: number; signal?: AbortSignal }): Promise<ScanResult[]>;
  associate(options: AssociateOptions): Promise<void>;
  disassociate(): Promise<void>;

  /** Install a key @sv-chain/ldn derived from the authentication exchange. */
  setKey(options: SetKeyOptions): Promise<void>;

  /**
   * Added by the Linux driver (D2: extend, don't break). Without this the kernel drops data
   * frames even after `setKey`: nl80211 gates the data path on NL80211_STA_FLAG_AUTHORIZED
   * regardless of how the key got there, and LDN's PSK association has no 4-way handshake to
   * set it implicitly. Call once, after the last `setKey`.
   */
  setAuthorized(): Promise<void>;

  /**
   * Assign the link-local address the LDN session hands out.
   *
   * UNRESOLVED, not fixed here: this contradicts this file's own header comment, which says
   * IP and UDP are built in userspace above this seam, never by the host kernel. It stays for
   * now because a hardware measurement is queued that may restore the kernel IP path for real
   * traffic (as opposed to just this address assignment) — don't guess ahead of that result
   * by removing, "simplifying", or reinterpreting this method in the meantime.
   */
  configureAddress(options: { address: string; broadcast: string; prefixLength: number }): Promise<void>;

  /**
   * Pin a neighbour entry, so the first datagram to a peer does not wait on ARP.
   * The console answers ARP late and by broadcast, and an unresolved neighbour
   * queues datagrams into a gap the game reads as link loss.
   */
  addNeighbor(ip: string, mac: MacAddress): Promise<void>;

  send(frame: InboundFrame): Promise<void>;
  /** Every inbound data/control frame, in order. Ends when the station closes. */
  frames(signal?: AbortSignal): AsyncIterable<InboundFrame>;
  /** Everything that isn't a frame: disassociation, raw action frames. Ends when the station closes. */
  events(signal?: AbortSignal): AsyncIterable<StationEvent>;

  close(): Promise<void>;
}

export interface Phy {
  readonly name: string;
  readonly driver: string;
  readonly capabilities: RadioCapabilities;
}

export interface RadioDriver {
  readonly name: string;
  listPhys(): Promise<Phy[]>;
  openStation(options: { phy?: string; signal?: AbortSignal }): Promise<Station>;
  close(): Promise<void>;
}

/** EtherType LDN authentication rides on. */
export const ETH_P_LDN = 0x88b7;
export const ETH_P_IPV4 = 0x0800;
