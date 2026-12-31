// Pre-join discovery. ldn/__init__.py's Scanner read raw radiotap frames from a Monitor and
// voted on the best channel per address over repeated hearings; @sv-chain/radio's frozen Station.scan()
// already does the channel-hop/dwell and hands back one ScanResult per heard advertisement, so the
// vote is replaced by last-seen-wins. There is no 802.11 information element for an LDN
// advertisement (it rides a vendor Action frame's body, not a beacon/probe IE), so by convention the
// driver is expected to stash that raw body — starting at the 0x7F vendor-specific category byte —
// under WLAN_EID_VENDOR_SPECIFIC in ScanResult.elements.
import { WLAN_EID_VENDOR_SPECIFIC, macKey, type MacAddress } from '../wire/index.ts';
import type { Station } from '../radio/driver.ts';
import { decodeAdvertisementFrame } from './advertisement.ts';
import type { KeyDerivation } from './key-derivation.ts';
import { CHANNEL_BANDS } from './network.ts';
import { parseAdvertisement, type NetworkInfo } from './network-info.ts';

export const LDN_ADVERTISEMENT_ELEMENT_ID = WLAN_EID_VENDOR_SPECIFIC;

export interface ScanOptions {
  channels: readonly number[];
  dwellMs: number;
  signal?: AbortSignal;
}

export async function scanNetworks(
  station: Station,
  protocols: ReadonlyMap<number, KeyDerivation>,
  options: ScanOptions,
): Promise<NetworkInfo[]> {
  if (options.channels.length === 0) return [];

  const results = await station.scan(options);

  const best = new Map<string, NetworkInfo>();
  const order: string[] = [];
  for (const result of results) {
    const raw = result.elements.find((e) => e.id === LDN_ADVERTISEMENT_ELEMENT_ID)?.bytes;
    if (!raw) continue;

    const info = tryDecodeAdvertisement(raw, protocols, result.bssid, result.channel);
    if (!info) continue;

    const key = macKey(result.bssid);
    if (!best.has(key)) order.push(key);
    best.set(key, info);
  }
  return order.map((key) => best.get(key)!);
}

function tryDecodeAdvertisement(
  raw: Uint8Array,
  protocols: ReadonlyMap<number, KeyDerivation>,
  address: MacAddress,
  channel: number,
): NetworkInfo | undefined {
  for (const [protocol, keyDerivation] of protocols) {
    try {
      const frame = decodeAdvertisementFrame(raw, keyDerivation, protocol);
      const band = CHANNEL_BANDS.get(channel) ?? 0;
      return parseAdvertisement(protocol, address, channel, band, frame);
    } catch {
      continue;
    }
  }
  return undefined;
}
