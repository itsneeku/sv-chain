/**
 * The channel <-> frequency map LDN actually uses, copied from `wlan.py`'s `Channels` dict
 * (2.4 GHz channels 1/6/11, 5 GHz 36/40/44/48). Not the full regulatory channel list: LDN
 * never associates outside these.
 */

const CHANNEL_TO_FREQ: Record<number, number> = {
  1: 2412,
  6: 2437,
  11: 2462,
  36: 5180,
  40: 5200,
  44: 5220,
  48: 5240,
};

const FREQ_TO_CHANNEL = new Map(Object.entries(CHANNEL_TO_FREQ).map(([ch, freq]) => [freq, Number(ch)]));

export function channelToFreqMhz(channel: number): number | undefined {
  return CHANNEL_TO_FREQ[channel];
}

export function freqMhzToChannel(freq: number): number | undefined {
  return FREQ_TO_CHANNEL.get(freq);
}
