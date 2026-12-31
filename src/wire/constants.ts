// 802.11 constants, ported from ldn/wlan.py. Interface/Monitor/Station-only values
// (SIOCGIFFLAGS, TUNSETIFF, IFF_*, ETH_P_ALL/IP/ARP) are dropped: those are the driver's job.

export const ETH_P_OUI = 0x88b7;

// The radiotap "WEP" flag asks mac80211 to encrypt an injected frame with the interface key.
export const IEEE80211_RADIOTAP_F_WEP = 0x04;
export const IEEE80211_RADIOTAP_F_FCS = 0x10;

export const RFC1042_SNAP_PREFIX = Uint8Array.of(0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00);

export const IEEE80211_FTYPE_MGMT = 0;
export const IEEE80211_FTYPE_CTL = 1;
export const IEEE80211_FTYPE_DATA = 2;
export const IEEE80211_FTYPE_EXT = 3;

export const IEEE80211_STYPE_ASSOC_REQ = 0;
export const IEEE80211_STYPE_ASSOC_RESP = 1;
export const IEEE80211_STYPE_REASSOC_REQ = 2;
export const IEEE80211_STYPE_REASSOC_RESP = 3;
export const IEEE80211_STYPE_PROBE_REQ = 4;
export const IEEE80211_STYPE_PROBE_RESP = 5;
export const IEEE80211_STYPE_BEACON = 8;
export const IEEE80211_STYPE_ATIM = 9;
export const IEEE80211_STYPE_DISASSOC = 10;
export const IEEE80211_STYPE_AUTH = 11;
export const IEEE80211_STYPE_DEAUTH = 12;
export const IEEE80211_STYPE_ACTION = 13;

export const WLAN_STATUS_SUCCESS = 0;
export const WLAN_STATUS_UNSPECIFIED_FAILURE = 1;
export const WLAN_STATUS_ASSOC_DENIED_UNSPEC = 12;
export const WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA = 17;

export const WLAN_REASON_UNSPECIFIED = 1;
export const WLAN_REASON_DISASSOC_STA_HAS_LEFT = 8;

function suite(oui: number, id: number): number {
  return (oui << 8) | id;
}

export const WLAN_CIPHER_SUITE_CCMP = 0x000fac04;
export const WLAN_AKM_SUITE_PSK = suite(0x000fac, 2);
export const WLAN_AUTH_OPEN = 0;

export const WLAN_EID_SSID = 0;
export const WLAN_EID_SUPP_RATES = 1;
export const WLAN_EID_DS_PARAMS = 3;
export const WLAN_EID_SUPPORTED_CHANNELS = 36;
export const WLAN_EID_HT_CAPABILITY = 45;
export const WLAN_EID_RSN = 48;
export const WLAN_EID_EXT_SUPP_RATES = 50;
export const WLAN_EID_EXT_CAPABILITY = 127;
export const WLAN_EID_VENDOR_SPECIFIC = 221;

export const CHANNELS: ReadonlyMap<number, number> = new Map([
  [1, 2412],
  [6, 2437],
  [11, 2462],
  [36, 5180],
  [40, 5200],
  [44, 5220],
  [48, 5240],
]);

export const FREQUENCIES: ReadonlyMap<number, number> = new Map(
  Array.from(CHANNELS, ([channel, freq]) => [freq, channel]),
);

export function mapFrequency(freq: number): number {
  const channel = FREQUENCIES.get(freq);
  if (channel === undefined) throw new Error(`Unknown frequency: ${freq}`);
  return channel;
}

export function isValidChannel(channel: number): boolean {
  return CHANNELS.has(channel);
}
