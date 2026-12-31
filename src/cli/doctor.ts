/**
 * `sv-chain doctor` — can this machine and this card run sv-chain?
 *
 * Four questions, in the order they bite:
 *
 *  1. **What cards are here**, and what does each one say it can do. Supported interface types
 *     and cipher suites come straight off NL80211_CMD_GET_WIPHY and cost nothing.
 *  2. **Is something else already using the card.** An ordinary Wi-Fi connection up on the same
 *     phy is the likeliest reason a run fails on a machine that is otherwise fine, and on its
 *     own it reads as a bare EBUSY from NEW_INTERFACE with nothing to explain it.
 *  3. **Does the firewall eat the console's replies.** Measured 2026-12-30: `ufw` was blocking
 *     804 packets on the LDN interface, the console's unicast replies included, while AF_PACKET
 *     (which taps the card before the firewall sees it) saw everything. A plain UDP socket then
 *     received the same traffic normally once the rule was added. So this names the firewall
 *     and gives the exact command, rather than letting a live run hang with no explanation.
 *  4. **Does the card's driver accept the five nl80211 calls a join is built out of**, and can
 *     it hear beacons. The scan half was all this used to do, and it only exercises monitor
 *     vif creation, SET_CHANNEL and AF_PACKET receive — so doctor passed and the run then
 *     died. `station-probe.ts` is the other half; read its header for what it does and does
 *     not prove.
 *
 * The station probe runs by default. Doctor already creates a monitor vif to scan with, so it
 * was never side-effect-free or usable without CAP_NET_ADMIN, and a doctor that skips the part
 * most likely to fail is the problem being fixed here. `--no-station` turns it off, and it is
 * skipped on its own when another interface is up on the same card, where it could only
 * return EBUSY and teach nobody anything.
 */
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import { Esp32RadioDriver, LinuxRadioDriver, type RadioDriver } from "../radio/index.ts";
import { FfiSocketProvider } from "../radio/ffi-socket-provider.ts";
import { Nl80211, IFTYPE_NAMES } from "../radio/nl80211.ts";
import { freqMhzToChannel } from "../radio/channels.ts";
import { probeStationPath, type StationProbeReport } from "../radio/station-probe.ts";
import { inspectRelease } from "../ladder/index.ts";
import { DEFAULT_HEN_DIR } from "./paths.ts";

const execFileAsync = promisify(execFile);

/** The cipher suites worth naming; anything else is printed as its hex value. */
const CIPHER_NAMES = new Map<number, string>([
  [0x000f_ac01, "WEP-40"],
  [0x000f_ac02, "TKIP"],
  [0x000f_ac04, "CCMP"],
  [0x000f_ac05, "WEP-104"],
  [0x000f_ac08, "GCMP"],
  [0x000f_ac09, "GCMP-256"],
  [0x000f_ac0a, "CCMP-256"],
]);

const WLAN_CIPHER_SUITE_CCMP = 0x000f_ac04;

export interface PhyReport {
  readonly name: string;
  readonly driver: string;
  readonly quirks: readonly string[];
  /** Interface types the phy advertises, named. Absent when the probe could not be read. */
  readonly iftypes?: readonly string[];
  readonly ciphers?: readonly string[];
  /** Whether CCMP is among them. Without it nothing else matters. */
  readonly ccmp?: boolean;
}

/** An interface already up on a phy — someone else's, not ours. */
export interface BusyInterface {
  readonly ifname: string;
  readonly iftype: string;
  readonly up: boolean;
  readonly channel: number | undefined;
}

export interface FirewallReport {
  readonly checked: boolean;
  readonly active: boolean | null;
  readonly note: string;
}

export interface ScanReport {
  readonly phy: string;
  readonly channels: readonly number[];
  readonly advertisements: number;
}

/**
 * The kaiHEN release on disk, as a pre-flight. Needs no console and no radio — it is pure
 * `stat` — so it belongs in the part of doctor a stranger can run before anything else.
 * Without `--hen-dir` the ladder silently falls back to the engine's 4.7 KB probe payload:
 * every rung PASSes and kaiHEN is never reached, so "is the release actually there, and
 * shaped right" is worth answering here rather than three minutes into a run.
 */
export interface ReleaseReport {
  readonly path: string;
  readonly ok: boolean;
  readonly problem?: string;
  readonly fileCount: number;
  readonly totalMiB: number;
  readonly bootstrap: boolean;
  readonly roMain: boolean;
  readonly largest?: { readonly target: string; readonly bytes: number };
}

export interface DoctorReport {
  readonly phys: readonly PhyReport[];
  readonly release: ReleaseReport;
  /** Interfaces already up on the phy doctor looked at. Empty is the state you want. */
  readonly busy: readonly BusyInterface[];
  readonly firewall: FirewallReport;
  readonly scan: ScanReport | null;
  readonly station: StationProbeReport | null;
  /** Why the station probe did not run, when it did not. */
  readonly stationSkipped?: string;
}

async function checkFirewall(): Promise<FirewallReport> {
  try {
    const { stdout } = await execFileAsync("ufw", ["status"]);
    const active = /^Status:\s*active/im.test(stdout);
    return {
      checked: true,
      active,
      note: active
        ? "ufw is active. If the console's traffic is visible to a sniffer (AF_PACKET) but a bound UDP socket receives nothing, this is why: allow the LDN interface explicitly — `sudo ufw allow in on ldnclient` — rather than disabling ufw."
        : "ufw is installed but not active; it is not the cause of a missing-UDP-traffic symptom.",
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // `ufw status` insists on uid 0, and a run deliberately holds two capabilities instead of
    // being root, so this is the normal outcome rather than a fault worth a wall of stderr.
    if (/need to be root|not permitted|Permission denied/i.test(message)) {
      return {
        checked: false,
        active: null,
        note: "`ufw status` needs root and this does not run as root. If a live run sees traffic on the interface but nothing on a bound UDP socket, the firewall is the usual cause: `sudo ufw status`, and allow the LDN interface with `sudo ufw allow in on ldnclient`.",
      };
    }
    if (/ENOENT|not found/i.test(message)) {
      return { checked: false, active: null, note: "ufw is not installed; if this machine runs another firewall, make sure it allows inbound traffic on the LDN interface." };
    }
    return { checked: false, active: null, note: `could not run \`ufw status\` (${message}); check this machine's firewall by hand.` };
  }
}

/** `up`, from the kernel's own view of the netdev. A down interface is not in our way. */
async function isUp(ifname: string): Promise<boolean> {
  try {
    return (await readFile(`/sys/class/net/${ifname}/operstate`, "utf8")).trim() !== "down";
  } catch {
    return false;
  }
}

/**
 * What this phy already carries, and the phy's own advertised capabilities, in one netlink
 * connection. Reading either needs no privilege, so this works even when the rest does not.
 */
async function readPhyState(phyName: string): Promise<{ busy: BusyInterface[]; caps: Pick<PhyReport, "iftypes" | "ciphers" | "ccmp"> }> {
  const provider = new FfiSocketProvider();
  try {
    const nl = await Nl80211.connect(provider);
    const wiphy = await nl.wiphyIndex(phyName);

    const caps = await nl.wiphyCapabilities(phyName).then(
      (c) => ({
        iftypes: [...c.supportedIftypes].map((t) => IFTYPE_NAMES.get(t) ?? `iftype ${t}`),
        ciphers: c.cipherSuites.map((s) => CIPHER_NAMES.get(s) ?? `0x${s.toString(16)}`),
        ccmp: c.cipherSuites.includes(WLAN_CIPHER_SUITE_CCMP),
      }),
      () => ({}),
    );

    const busy: BusyInterface[] = [];
    for (const iface of await nl.listInterfaces()) {
      if (iface.wiphy !== wiphy) continue;
      busy.push({
        ifname: iface.ifname,
        iftype: IFTYPE_NAMES.get(iface.iftype) ?? `iftype ${iface.iftype}`,
        up: await isUp(iface.ifname),
        channel: iface.freqMhz === undefined ? undefined : freqMhzToChannel(iface.freqMhz),
      });
    }
    return { busy, caps };
  } finally {
    await provider.close().catch(() => {});
  }
}

function checkRelease(henDir: string): ReleaseReport {
  const release = inspectRelease(henDir);
  return {
    path: release.ship,
    ok: release.ok,
    ...(release.problem ? { problem: release.problem } : {}),
    fileCount: release.files.length,
    totalMiB: Number((release.totalBytes / (1024 * 1024)).toFixed(1)),
    bootstrap: release.bootstrapBytes !== undefined,
    roMain: release.roMainBytes !== undefined,
    ...(release.largest ? { largest: release.largest } : {}),
  };
}

export async function runDoctor(
  options: { phy?: string; channels?: readonly number[]; radio?: "linux" | "esp32"; port?: string; station?: boolean; henDir?: string } = {},
): Promise<DoctorReport> {
  const release = checkRelease(options.henDir ?? DEFAULT_HEN_DIR);
  const driver: RadioDriver =
    options.radio === "esp32"
      ? await Esp32RadioDriver.open(options.port ? { path: options.port } : {})
      : await LinuxRadioDriver.open();
  try {
    const phys = await driver.listPhys();
    const firewall = await checkFirewall();
    const phyName = options.phy ?? phys[0]?.name;

    const reports: PhyReport[] = phys.map((p) => ({ name: p.name, driver: p.driver, quirks: p.capabilities.quirks }));
    let busy: BusyInterface[] = [];
    if (phyName && options.radio !== "esp32") {
      const state = await readPhyState(phyName).catch(() => ({ busy: [] as BusyInterface[], caps: {} }));
      busy = state.busy;
      const index = reports.findIndex((r) => r.name === phyName);
      if (index >= 0) reports[index] = { ...reports[index]!, ...state.caps };
    }

    let scan: ScanReport | null = null;
    if (phyName) {
      const channels = options.channels ?? [1, 6, 11];
      const station = await driver.openStation({ phy: phyName });
      try {
        const results = await station.scan({ channels, dwellMs: 500 });
        scan = { phy: phyName, channels, advertisements: results.length };
      } finally {
        await station.close();
      }
    }

    let stationReport: StationProbeReport | null = null;
    let stationSkipped: string | undefined;
    const upHere = busy.filter((b) => b.up);
    if (options.station === false) stationSkipped = "--no-station";
    else if (options.radio === "esp32") stationSkipped = "the station probe is nl80211-only; an ESP32 board has no host interface";
    else if (upHere.length) stationSkipped = `${upHere.map((b) => b.ifname).join(", ")} is up on ${phyName}, so this could only report that the card is busy`;
    else if (!phyName) stationSkipped = "no wifi phy to probe";
    else stationReport = await probeStationPath(phyName);

    return {
      phys: reports,
      release,
      busy,
      firewall,
      scan,
      station: stationReport,
      ...(stationSkipped ? { stationSkipped } : {}),
    };
  } finally {
    await driver.close();
  }
}

/**
 * The report as a stranger should read it: sentences, not netlink codes. The kernel's own
 * words are still quoted under a step that failed, because that sentence is usually the whole
 * answer — but it comes with a line saying what it means.
 */
export function formatDoctorReport(report: DoctorReport): string {
  const out: string[] = [];

  out.push("Wi-Fi cards on this machine");
  for (const phy of report.phys) {
    out.push(`  ${phy.name}  ${phy.driver}`);
    if (phy.iftypes) out.push(`    can be: ${phy.iftypes.join(", ")}`);
    if (phy.ciphers) {
      out.push(`    encryption: ${phy.ciphers.join(", ")}`);
      if (phy.ccmp === false) out.push("    no CCMP — this card cannot do the encryption LDN uses, so it cannot run sv-chain.");
    }
    if (phy.quirks.length) out.push(`    quirks applied: ${phy.quirks.join(", ")}`);
  }
  if (!report.phys.length) out.push("  none (nothing in /sys/class/ieee80211)");

  // Only interfaces that are UP. A down netdev is not in our way, and reporting it under this
  // heading reads as a problem when it is not.
  const inTheWay = report.busy.filter((b) => b.up);
  if (inTheWay.length) {
    out.push("", "Already using that card");
    for (const b of inTheWay) {
      const where = b.channel === undefined ? "" : ` on channel ${b.channel}`;
      out.push(`  ${b.ifname} (${b.iftype})${where} — UP`);
    }
    {
      out.push(
        "  Your normal Wi-Fi is up on this card. A run makes its own interfaces here and the",
        "  driver will usually refuse them. Take it down, use Ethernet instead, or plug in a",
        "  second adapter and pass --phy.",
      );
    }
  }

  out.push("", "The kaiHEN release");
  out.push(`  ${report.release.path}`);
  if (!report.release.ok) {
    out.push(`  ${report.release.problem}`);
    out.push("  Without a usable release the ladder runs the engine's own small probe payload:");
    out.push("  every rung reports PASS and kaiHEN is never reached.");
  } else {
    out.push(`  ${report.release.fileCount} files, ${report.release.totalMiB} MiB`);
    if (report.release.largest) {
      out.push(`  largest: ${report.release.largest.target} (${(report.release.largest.bytes / (1024 * 1024)).toFixed(1)} MiB)`);
    }
    out.push(`  bootstrap.bin: ${report.release.bootstrap ? "present" : "MISSING — hen-start cannot run"}`);
    out.push(`  kaihen/bin/ro/main: ${report.release.roMain ? "present" : "MISSING — the run would fall back to the probe payload and never reach kaiHEN"}`);
  }

  out.push("", "Firewall");
  out.push(`  ${report.firewall.note}`);

  out.push("", "Hearing beacons (monitor mode)");
  if (report.scan) {
    out.push(`  ${report.scan.phy}: ${report.scan.advertisements} frame(s) on channels ${report.scan.channels.join(", ")}`);
    if (report.scan.advertisements === 0) {
      out.push("  Nothing at all was heard. Either there are no networks nearby, or this card cannot");
      out.push("  receive in monitor mode — which sv-chain needs to find the console's lobby.");
    }
  } else {
    out.push("  not run");
  }

  out.push("", "The station path (what a join actually does)");
  if (report.stationSkipped) {
    out.push(`  skipped: ${report.stationSkipped}`);
  } else if (report.station) {
    if (report.station.controlPort === "nl80211") {
      out.push("  control port: over nl80211 — the path every run so far has used.");
    } else if (report.station.controlPort === "netdev") {
      out.push(
        "  control port: over the network interface. This card does not advertise",
        "  NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, so the join leaves that flag out and",
        "  carries EtherType 0x88B7 on a raw socket bound to the station interface instead.",
        "  This fallback has never been run on any card. Two other things it cannot check may",
        "  still stop the run: finding the lobby needs a monitor interface, and the CCMP key is",
        "  installed by hand with no 4-way handshake.",
      );
    }
    for (const s of report.station.steps) {
      const mark = s.verdict === "ok" ? "ok  " : s.verdict === "failed" ? "FAIL" : "?   ";
      out.push(`  ${mark} ${s.command}`);
      out.push(`       ${s.purpose}`);
      if (s.error) out.push(`       ${s.error}`);
      out.push(`       ${s.meaning}`);
    }
    out.push("", `  ${report.station.verdict}`);
  } else {
    out.push("  not run");
  }

  return out.join("\n");
}
