// Drives the real kernel (same justification as `test/radio/ffi-socket-provider.test.ts`): proves the
// NL80211_ATTR_SUPPORTED_IFTYPES / CIPHER_SUITES probe actually parses what a live GET_WIPHY
// reply contains, rather than only synthetic bytes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync } from 'node:fs';
import { FfiSocketProvider } from '../../src/radio/ffi-socket-provider.ts';
import { Nl80211, NL80211_IFTYPE_STATION } from '../../src/radio/nl80211.ts';
import { capabilitiesFor, driverName } from '../../src/radio/quirks.ts';

const hasWifi = existsSync('/sys/class/ieee80211') && readdirSync('/sys/class/ieee80211').length > 0;

test('wiphyCapabilities() reads real supported iftypes and cipher suites from phy0', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const [phyName] = readdirSync('/sys/class/ieee80211').sort();
  assert.ok(phyName);

  const provider = new FfiSocketProvider();
  try {
    const nl = await Nl80211.connect(provider);
    const caps = await nl.wiphyCapabilities(phyName!);

    assert.equal(typeof caps.index, 'number');
    // Every wifi card speaks station mode; this is the one interface type every driver must
    // advertise, so it is the one iftype safe to assert on hardware this has never run on.
    assert.ok(caps.supportedIftypes.has(NL80211_IFTYPE_STATION));
    assert.ok(caps.cipherSuites.length > 0);
  } finally {
    await provider.close();
  }
});

test('listInterfaces() finds this machine\'s own wifi interfaces and says which phy each is on', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const provider = new FfiSocketProvider();
  try {
    const nl = await Nl80211.connect(provider);
    const interfaces = await nl.listInterfaces();

    // Every interface the dump reports must name a phy that really exists, since that is the
    // key `sv-chain doctor` groups by when it says "something else is using this card".
    const phyIndexes = new Set<number>();
    for (const phyName of readdirSync('/sys/class/ieee80211')) phyIndexes.add(await nl.wiphyIndex(phyName));
    for (const iface of interfaces) {
      assert.ok(phyIndexes.has(iface.wiphy), `${iface.ifname} claims phy index ${iface.wiphy}`);
      assert.ok(iface.ifname.length > 0);
      assert.ok(existsSync(`/sys/class/net/${iface.ifname}`), `${iface.ifname} should be a real netdev`);
    }
  } finally {
    await provider.close();
  }
});

test('capabilitiesFor() keeps the measured iwlwifi quirk and gives every card the three card-independent ones', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const [phyName] = readdirSync('/sys/class/ieee80211').sort();
  assert.ok(phyName);
  const driver = await driverName(phyName!);
  const capabilities = capabilitiesFor(driver);

  const everyCard = ['power-save-off', 'stale-vif-cleanup', 'static-ip-fallback'];
  const expected = driver === 'iwlwifi' ? ['no-ap-mode', ...everyCard] : everyCard;
  assert.deepEqual([...capabilities.quirks].sort(), expected.sort());
});
