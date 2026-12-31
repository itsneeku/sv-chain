// This is the one test in the suite that is not a byte-diff: it drives the real kernel
// through `FfiSocketProvider` end to end (open an AF_NETLINK socket, resolve "nl80211" by
// name, join its "mlme" multicast group, read back a GET_WIPHY dump, close) — the actual
// path `scripts/doctor.ts` and the live driver use, minus hardware association. It needs no
// capability (AF_NETLINK is unprivileged) and no console, only a kernel with wifi support;
// it skips itself if neither nl80211 nor a phy is present, rather than fabricate a pass.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync } from 'node:fs';
import { FfiSocketProvider } from '../../src/radio/ffi-socket-provider.ts';
import { Nl80211 } from '../../src/radio/nl80211.ts';

const hasWifi = existsSync('/sys/class/ieee80211') && readdirSync('/sys/class/ieee80211').length > 0;

test('Nl80211.connect() resolves the real "nl80211" family and its "mlme" group', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const provider = new FfiSocketProvider();
  try {
    const nl = await Nl80211.connect(provider);
    // No public accessor for the resolved family id; proving the family resolved at all
    // (resolveFamily throws if "nl80211" isn't found) plus a real wiphy lookup below is
    // the meaningful assertion — getting this far without throwing already means the whole
    // chain (SocketProvider -> NetlinkSocket -> genl family resolution) worked against the
    // live kernel.
    assert.ok(nl);
  } finally {
    await provider.close();
  }
});

test('wiphyIndex() resolves a real phy name to a real wiphy index via GET_WIPHY', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const [phyName] = readdirSync('/sys/class/ieee80211').sort();
  assert.ok(phyName);

  const provider = new FfiSocketProvider();
  try {
    const nl = await Nl80211.connect(provider);
    const index = await nl.wiphyIndex(phyName!);
    assert.equal(typeof index, 'number');
    assert.ok(index >= 0);
  } finally {
    await provider.close();
  }
});

test('wiphyIndex() rejects a phy name the kernel does not have', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const provider = new FfiSocketProvider();
  try {
    const nl = await Nl80211.connect(provider);
    await assert.rejects(() => nl.wiphyIndex('phy999999-does-not-exist'));
  } finally {
    await provider.close();
  }
});

test('closeHandle() on a handle that spawned a recv worker resolves (the worker actually stops)', { skip: hasWifi ? false : 'no wifi phy on this machine' }, async () => {
  const provider = new FfiSocketProvider();
  const handle = await provider.open(16 /* AF_NETLINK */, 3 /* SOCK_RAW */, 16 /* NETLINK_GENERIC */);
  const unsubscribe = provider.onData(handle, () => {}); // forces a recv worker to spawn
  await provider.closeHandle(handle); // must resolve, not hang
  unsubscribe();
});
