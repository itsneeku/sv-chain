/**
 * Named capabilities and quirks, and the real behaviour each one turns on. Named, rather
 * than hidden in the driver. The facts for iwlwifi are measured, not guessed.
 */

import { readlink, writeFile, readFile, access, readdir } from 'node:fs/promises';
import { writeFileSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { RadioCapabilities } from './driver.ts';
import type { Nl80211 } from './nl80211.ts';

const execFileAsync = promisify(execFile);

export async function listPhyNames(): Promise<string[]> {
  try {
    return (await readdir('/sys/class/ieee80211')).sort();
  } catch {
    return [];
  }
}

export async function driverName(phy: string): Promise<string | undefined> {
  try {
    const link = await readlink(`/sys/class/ieee80211/${phy}/device/driver`);
    return link.split('/').pop();
  } catch {
    return undefined;
  }
}

/**
 * The three quirks every Linux card gets. Each was found on iwlwifi, but none of them is
 * anything to do with iwlwifi, and the reference applies all three regardless of card:
 *
 *  - `power-save-off`: pokeldn's own `ldnd._power_save_off` is about rtw88, not iwlwifi —
 *    "rtw88 starts a station in 802.11 power save, which wakes only for the console's beacons
 *    and holds the link to about a dozen exchanges a second". That rate would not survive the
 *    leak or the 11-ACK bootstrap, and rtw88 is what pokeldn recommends.
 *  - `static-ip-fallback`: pokeldn's `ldn/transport.tune_iface` applies it to every Linux card,
 *    skipping only when an ESP32 board is the radio.
 *  - `stale-vif-cleanup`: a leftover vif fails the next NEW_INTERFACE of the same name. Pure
 *    hygiene, with nothing card-specific in it.
 *
 * Each is a no-op or harmless where it is not needed: `power-save-off` already swallows the
 * EOPNOTSUPP a card answers when it has nothing to turn off, `applyStaticIpFallback` skips a
 * sysctl that does not exist, and `cleanupStaleVif` does nothing when there is no stale vif.
 * Measured on iwlwifi only — on any other card this is reasoning from the reference, not a
 * hardware claim.
 */
const EVERY_CARD = ['power-save-off', 'static-ip-fallback', 'stale-vif-cleanup'] as const;

/**
 * `no-ap-mode` is a measured fact about iwlwifi, not something nl80211 reports: that card
 * refuses a CCMP key on a monitor vif, which is what LDN hosting would need, and there is no
 * attribute for it. It is reported by `sv-chain doctor` and nothing else — this project only
 * ever joins a console's Union Circle, so no code path asks whether a card could host.
 */
export function capabilitiesFor(driver: string | undefined): RadioCapabilities {
  return { quirks: driver === 'iwlwifi' ? ['no-ap-mode', ...EVERY_CARD] : [...EVERY_CARD] };
}

/**
 * The ESP32 board's own entry, kept beside iwlwifi's for the same reason that one is here: these
 * are facts about a piece of hardware, not something any query reports. Unlike iwlwifi's, they are
 * read off pokeldn's host code and the firmware source — **no board has ever been run** — so none
 * of them is a measurement, and none of iwlwifi's quirks is borrowed.
 *
 * The quirk names say what the ESP32 driver actually does differently:
 *  - `key-at-join`: `STA_JOIN` carries the CCMP key, so `associate()` is deferred until `setKey()`.
 *  - `bssid-required`: the firmware joins by BSSID; the driver takes it from its own scan when the
 *    caller names none.
 *  - `userspace-ip`: there is no host interface, so `configureAddress` and `addNeighbor` do nothing.
 *  - `host-watchdog`: the board leaves the network if the host stops sending ALIVE for 5 s.
 *  - `no-ap-mode`: AP_START is not implemented host-side, so this driver cannot host a network.
 *  - `2ghz-only`: the board refuses channels above 14.
 */
export function esp32Capabilities(): RadioCapabilities {
  return {
    quirks: ['key-at-join', 'bssid-required', 'userspace-ip', 'host-watchdog', 'no-ap-mode', '2ghz-only'],
  };
}

/** "stale-vif-cleanup": a vif left over from a run that did not get to disassociate fails the
 * next NEW_INTERFACE of the same name, or the next association (nl80211 status 1). Call
 * before creating `name`. */
export async function cleanupStaleVif(nl: Nl80211, name: string): Promise<void> {
  const index = await ifNameToIndex(name);
  if (index !== undefined) {
    await nl.delInterface(index).catch(() => {});
  }
}

async function ifNameToIndex(name: string): Promise<number | undefined> {
  try {
    const raw = await readFile(`/sys/class/net/${name}/ifindex`, 'utf8');
    return Number.parseInt(raw.trim(), 10);
  } catch {
    return undefined; // no such interface
  }
}

/**
 * The two rp_filter keys that are NOT scoped to our vif, so they outlive it.
 *
 * `all` has to be written because the effective setting for an interface is
 * `max(all.rp_filter, <iface>.rp_filter)` — turning it off only on the vif would do nothing
 * while `all` is 1 or 2. `default` seeds interfaces created later. Both are reverse-path
 * (anti-spoofing) filtering for the whole machine, so leaving them off after a run quietly
 * lowers the host's hardening. `restoreGlobalSysctls` puts back whatever was there.
 */
const GLOBAL_RP_FILTER = ['net.ipv4.conf.all.rp_filter', 'net.ipv4.conf.default.rp_filter'] as const;

/** What `applyStaticIpFallback` changed outside the vif, for `restoreGlobalSysctls`. */
export type GlobalSysctlSnapshot = ReadonlyArray<readonly [key: string, value: string]>;

/**
 * The still-owed restore, and the exit handler that pays it if nothing else does.
 *
 * The ordinary path is `teardownVif` -> `restoreGlobalSysctls`, which runs on a clean exit
 * and clears this. A Ctrl+C or a crash does not get there, and leaving a stranger's machine
 * with reverse-path filtering off is not an acceptable way to end. `process.on('exit')` is
 * the last point anything runs, and only synchronous work survives it, so the writes here
 * are `writeFileSync`.
 *
 * There is no double write: whichever path runs first takes `owed` and leaves `undefined`
 * behind, so the other finds nothing to do.
 */
let owed: GlobalSysctlSnapshot | undefined;
let exitHandlerInstalled = false;

function restoreOwedSync(): void {
  const snapshot = owed;
  owed = undefined;
  if (!snapshot) return;
  for (const [key, value] of snapshot) {
    try {
      writeFileSync(sysctlPath(key), value);
    } catch {
      // The process is already on its way out; there is nowhere useful to report this.
    }
  }
}

/** "static-ip-fallback": the kernel's own address assignment does not reach LDN's link-local
 * subnet broadcasts; mirrors `tune_iface` in `pokeldn/ldn/transport.py` — rp_filter off,
 * accept_local on, the broadcast route pinned in the local table. Needs root, same as
 * everything else this driver does.
 *
 * Applied on every card. pokeldn applies it on every Linux card too, and the only part of it
 * that is not scoped to our own vif is the two rp_filter keys below. We have hardware data for
 * exactly one card, so narrowing this by driver name would be a guess, not a measurement.
 *
 * Returns the previous values of the machine-wide keys; everything else it writes is scoped to
 * `ifname` and dies when the vif is deleted. */
export async function applyStaticIpFallback(ifname: string, keepIp: string, broadcastIp: string): Promise<GlobalSysctlSnapshot> {
  // Only the keys that are not already off. A key reading "0" needs no write and no restore,
  // so on a machine that already has reverse-path filtering off we touch nothing machine-wide
  // and say nothing. Where a key is on, this is exactly what it always did: snapshot, zero,
  // put back in `teardownVif`.
  const previous: Array<readonly [string, string]> = [];
  for (const key of GLOBAL_RP_FILTER) {
    const was = await readSysctl(key);
    if (was !== undefined && was !== '0') previous.push([key, was]);
  }
  if (previous.length) {
    owed = previous;
    if (!exitHandlerInstalled) {
      exitHandlerInstalled = true;
      process.on('exit', restoreOwedSync);
    }
    // Machine-wide, not scoped to our interface, so say it out loud rather than changing a
    // stranger's hardening in silence.
    console.error(
      `[sv-chain] turning off reverse-path filtering for this run: ${previous.map(([key]) => key).join(', ')}` +
        ` (was ${previous.map(([, value]) => value).join(', ')}; put back when the run ends)`,
    );
  }

  for (const key of [`net.ipv4.conf.${ifname}.rp_filter`, ...previous.map(([key]) => key)]) {
    await writeSysctl(key, '0');
  }
  await writeSysctl(`net.ipv4.conf.${ifname}.accept_local`, '1');

  await execFileAsync('ip', [
    'route',
    'replace',
    'table',
    'local',
    'broadcast',
    broadcastIp,
    'dev',
    ifname,
    'proto',
    'static',
    'scope',
    'link',
    'src',
    keepIp,
  ]);
  return previous;
}

/** Puts the machine-wide keys back where `applyStaticIpFallback` found them. Best effort: a run
 * that is being torn down must not fail here, and a key that has gone away needs nothing. */
export async function restoreGlobalSysctls(snapshot: GlobalSysctlSnapshot): Promise<void> {
  owed = undefined; // paid here; the exit handler has nothing left to do
  for (const [key, value] of snapshot) await writeSysctl(key, value).catch(() => {});
}

function sysctlPath(key: string): string {
  return `/proc/sys/${key.replaceAll('.', '/')}`;
}

async function readSysctl(key: string): Promise<string | undefined> {
  try {
    return (await readFile(sysctlPath(key), 'utf8')).trim();
  } catch {
    return undefined;
  }
}

async function writeSysctl(key: string, value: string): Promise<void> {
  const path = sysctlPath(key);
  try {
    await access(path);
  } catch {
    return;
  }
  await writeFile(path, value);
}
