/**
 * Does this card's driver accept the five nl80211 operations a join is built out of?
 *
 * `sv-chain doctor` used to list phys, check the firewall and scan. A scan only proves monitor
 * vif creation, SET_CHANNEL and AF_PACKET receive — none of which is where a foreign card
 * fails. The failure a stranger actually hits is on the station side, and the result was a
 * doctor that passed and a run that then died.
 *
 * So this walks the same path a join does, in the same order, and reports each step:
 *
 *   NEW_INTERFACE (station)  the vif a join lives on
 *   CONNECT                  the real attribute set, to an SSID that does not exist
 *   NEW_KEY                  a dummy CCMP group key
 *   REGISTER_FRAME           the action-frame subscription LDN signalling arrives on
 *   SET_STATION              NL80211_STA_FLAG_AUTHORIZED, which opens the data path
 *
 * **It never associates with anything and needs no console.** The CONNECT goes to a random
 * 16-byte SSID on channel 1 and is torn down immediately; what is being read is the kernel's
 * *ack*, not any association.
 *
 * Before the CONNECT it asks the phy which control-port path it can take, and reports that
 * too. A card that does not advertise NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211 is sent a
 * CONNECT without that flag and carries EtherType 0x88B7 over the netdev instead. That is the
 * untried half of this project's hardware story, so the report names which half a card landed
 * in rather than only passing or failing it.
 *
 * Two steps cannot be conclusive without a real peer, and say so rather than pretending:
 * NEW_KEY and SET_STATION both address a station the kernel has never heard of, so ENOENT
 * from either is the expected answer on a perfectly good card. Only a refusal that is *not*
 * about the missing peer — EOPNOTSUPP, EPERM, EINVAL — means anything.
 *
 * The vif is deleted whatever happens, including on a throw.
 */

import { trace } from '../log.ts';
import { FfiSocketProvider } from './ffi-socket-provider.ts';
import type { SocketProvider } from './socket-provider.ts';
import { Nl80211, NL80211_IFTYPE_STATION, IEEE80211_STYPE_ACTION, type ControlPortTransport } from './nl80211.ts';
import { RouteController } from './rtnetlink.ts';
import { buildAssociationIe } from './linux.ts';
import { channelToFreqMhz } from './channels.ts';
import { parseMac } from './mac.ts';
import { cleanupStaleVif } from './quirks.ts';

/** Short on purpose: an interface name has to fit in 15 characters, and this must not collide
 * with the `ldnclient` vif a real run uses — a doctor run must never delete a live run's vif. */
const PROBE_VIF = 'svchaindoc0';

/** A locally-administered address the probe uses as the "peer" for the two steps that need
 * one. Nothing is sent to it; it only has to be a syntactically valid MAC the kernel has
 * never seen, so its answer is about the command and not about this particular station. */
const NOWHERE = parseMac('02:00:00:00:00:01');

const WLAN_CIPHER_SUITE_CCMP = 0x000f_ac04;

/** Where a step lands. `inconclusive` is a refusal that a good card gives too — see the file
 * comment; it is not a pass and not a failure. */
export type StepVerdict = 'ok' | 'failed' | 'inconclusive';

export interface ProbeStep {
  /** The nl80211 command, as a reader would find it in the kernel source. */
  readonly command: string;
  /** What the join uses it for, in words. */
  readonly purpose: string;
  readonly verdict: StepVerdict;
  /** The kernel's own sentence, ext-ack text included, when it refused. */
  readonly error?: string;
  /** Plain language: what this result means for whether a run would work. */
  readonly meaning: string;
}

export interface StationProbeReport {
  readonly phy: string;
  readonly steps: readonly ProbeStep[];
  /**
   * Which way this card would carry EtherType 0x88B7 — the thing a FullMAC card differs on.
   * Absent when the probe could not read the phy at all.
   */
  readonly controlPort?: ControlPortTransport;
  /** One sentence for a stranger: can this card run sv-chain? */
  readonly verdict: string;
}

/** The errno name `netlink.ts` put in the message, e.g. "EOPNOTSUPP". */
function errnoOf(message: string): string | undefined {
  return /failed: ([A-Z][A-Z0-9]+) \(-?\d+\)/.exec(message)?.[1];
}

/**
 * Reads one failed step. `peerDependent` marks the two commands that address a station the
 * kernel has never heard of, where "no such station" is the right answer and says nothing
 * about the card.
 */
function readFailure(
  command: string,
  message: string,
  peerDependent: boolean,
  transport: ControlPortTransport,
): { verdict: StepVerdict; meaning: string } {
  const errno = errnoOf(message);

  if (errno === 'EPERM' || errno === 'EACCES') {
    return {
      verdict: 'inconclusive',
      meaning: 'refused for lack of privilege, not by the card. This needs CAP_NET_ADMIN and CAP_NET_RAW; `npm run doctor` arranges them.',
    };
  }
  if (errno === 'EBUSY') {
    return {
      verdict: 'failed',
      meaning: 'the card is busy. Something else is using it — take your normal Wi-Fi connection down on this card, or use --phy to pick another.',
    };
  }
  if (peerDependent && (errno === 'ENOENT' || errno === 'ENODEV')) {
    return {
      verdict: 'inconclusive',
      meaning: 'refused because there is no station to apply it to, which is the right answer with no console present. Nothing is proven either way.',
    };
  }
  if (errno === 'EOPNOTSUPP' || errno === 'ENOTSUP') {
    if (command !== 'NL80211_CMD_CONNECT') {
      return { verdict: 'failed', meaning: 'this driver does not implement the command. sv-chain needs it, so this card cannot run sv-chain as it stands.' };
    }
    return {
      verdict: 'failed',
      meaning:
        transport === 'nl80211'
          ? 'this driver will not take the attribute set a join needs, even though the phy advertised support for carrying the control port over nl80211. There is nothing left to fall back to.'
          : 'this driver will not take the attribute set a join needs, with the control port already dropped back to the network interface. That is the FullMAC/softmac dividing line: the firmware does its own association and key handling, and there is no way in. This card cannot run sv-chain.',
    };
  }
  return { verdict: 'failed', meaning: 'the driver refused, and not for a reason this knows how to read. The kernel\'s own words are above.' };
}

/** `ok`/`failed`/`inconclusive` for a step that the kernel accepted. */
function accepted(command: string, peerDependent: boolean, transport: ControlPortTransport): string {
  if (peerDependent) return 'accepted, though with no real station present that is weaker evidence than it looks.';
  if (command !== 'NL80211_CMD_CONNECT') return 'accepted.';
  return transport === 'nl80211'
    ? 'the driver took the whole attribute set a real join uses, control port over nl80211 included. This is the check that rules out FullMAC cards, and this card passed it.'
    : 'the driver took the attribute set, but without the control port over nl80211 — that flag was left out because this phy does not advertise it. The join would carry 0x88B7 over the network interface instead, which no card has ever been run on.';
}

async function step(
  command: string,
  purpose: string,
  peerDependent: boolean,
  transport: ControlPortTransport,
  work: () => Promise<unknown>,
): Promise<ProbeStep> {
  try {
    await work();
    const result: ProbeStep = { command, purpose, verdict: 'ok', meaning: accepted(command, peerDependent, transport) };
    trace({ rec: 'station-probe', command, verdict: result.verdict });
    return result;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const { verdict, meaning } = readFailure(command, message, peerDependent, transport);
    trace({ rec: 'station-probe', command, verdict, error: message });
    return { command, purpose, verdict, error: message, meaning };
  }
}

/** One sentence a stranger can act on, from the steps that are conclusive. */
export function verdictFor(steps: readonly ProbeStep[], transport?: ControlPortTransport): string {
  const failed = steps.filter((s) => s.verdict === 'failed');
  if (failed.length) {
    return `This card will not work: ${failed.map((s) => s.command).join(', ')} ${failed.length === 1 ? 'was' : 'were'} refused. ${failed[0]!.meaning}`;
  }
  const untried =
    transport === 'netdev'
      ? ' It would carry the control port over the network interface, which no card has ever been run on, and two things this probe cannot check — finding the lobby with a monitor interface, and installing the CCMP key by hand — may still stop it.'
      : '';
  const inconclusive = steps.filter((s) => s.verdict === 'inconclusive');
  if (inconclusive.some((s) => /privilege/.test(s.meaning))) {
    return 'Nothing was proven: the kernel refused for lack of privilege. Run it through `npm run doctor`, which asks for the two capabilities it needs.';
  }
  if (inconclusive.length) {
    return `This card accepted everything that can be checked without a console. The ${inconclusive.length} step(s) marked inconclusive need a real console to settle, and failing them here is normal.${untried}`;
  }
  return `This card accepted every step a join is built out of.${untried}`;
}

/**
 * Runs the probe on `phy`. `provider` is only for tests, which drive it against a fake kernel;
 * a real call opens its own.
 */
export async function probeStationPath(phy: string, provider?: SocketProvider): Promise<StationProbeReport> {
  const client = provider ?? new FfiSocketProvider();
  const ownsClient = provider === undefined;
  const nl = await Nl80211.connect(client);
  // The real join brings the vif up between NEW_INTERFACE and CONNECT (`linux.ts`'s
  // `associate`). Without it the kernel answers every later command ENETDOWN, which reads as
  // "this card cannot do it" when the truth is "this probe never switched it on".
  const route = await RouteController.connect(client);
  const steps: ProbeStep[] = [];
  let ifindex: number | undefined;
  let controlPort: ControlPortTransport | undefined;

  try {
    const caps = await nl.wiphyCapabilities(phy);
    const wiphy = caps.index;
    controlPort = caps.controlPort;

    // Any leftover from a previous doctor run would fail this one, so take it away first —
    // the same hygiene `cleanupStaleVif` does for a real run's vif.
    await cleanupStaleVif(nl, PROBE_VIF);

    steps.push(
      await step('NL80211_CMD_NEW_INTERFACE', 'creates the station interface a join lives on', false, controlPort, async () => {
        ({ ifindex } = await nl.newInterface(wiphy, PROBE_VIF, NL80211_IFTYPE_STATION, false));
      }),
    );
    if (ifindex === undefined) return { phy, steps, controlPort, verdict: verdictFor(steps, controlPort) };
    const vif = ifindex;
    await route.up(vif);

    // An SSID no console advertises, so this cannot join anything by accident. 16 random bytes
    // rather than a fixed string: a fixed one could in principle match a real network nearby.
    const ssid = crypto.getRandomValues(new Uint8Array(16));
    const freq = channelToFreqMhz(1)!;
    const transport = controlPort;
    const carrying =
      transport === 'nl80211'
        ? 'associates, carrying the control port over nl80211'
        : 'associates, carrying the control port over the network interface';
    steps.push(
      await step('NL80211_CMD_CONNECT', carrying, false, transport, () =>
        nl.connectRequest(vif, ssid, freq, undefined, buildAssociationIe(), transport),
      ),
    );
    // Whether it was accepted or not: stop any attempt this started before going on.
    await nl.disconnect(vif).catch(() => {});

    steps.push(
      await step('NL80211_CMD_NEW_KEY', 'installs the CCMP key LDN derives by hand', true, transport, () =>
        nl.newKey(vif, undefined, 1, WLAN_CIPHER_SUITE_CCMP, new Uint8Array(16)),
      ),
    );
    steps.push(
      await step('NL80211_CMD_REGISTER_FRAME', "subscribes to the action frames LDN's signalling arrives on", false, transport, () =>
        nl.registerFrame(vif, IEEE80211_STYPE_ACTION),
      ),
    );
    steps.push(
      await step('NL80211_CMD_SET_STATION', 'marks the peer authorized, which opens the data path', true, transport, () =>
        nl.setAuthorized(vif, NOWHERE),
      ),
    );

    return { phy, steps, controlPort, verdict: verdictFor(steps, controlPort) };
  } finally {
    if (ifindex !== undefined) await nl.delInterface(ifindex).catch(() => {});
    if (ownsClient) await client.close().catch(() => {});
  }
}
