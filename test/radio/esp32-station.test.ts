// Drives the ESP32 `Station` through a whole lifecycle — scan, associate, key, send, receive,
// disassociate — against `FakeBoard`, which starts in the worst case: boot text with no delimiter,
// replies split across reads, a frame held half-delivered, a corrupt checksum, and a RESULT naming
// somebody else's command arriving first.
//
// This proves the host side agrees with itself. It is NOT evidence that any of it works on a
// board: no board exists. What agrees with the implementation that has talked to firmware is
// a byte-diff against pokeldn.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Esp32RadioDriver } from '../../src/radio/esp32.ts';
import { Esp32Link } from '../../src/radio/esp32-link.ts';
import { CMD_ALIVE, CMD_CHANNEL, CMD_ETH_TX, CMD_STA_JOIN, CMD_STOP, staJoinPayload } from '../../src/radio/esp32-protocol.ts';
import { ETH_P_IPV4, ETH_P_LDN, type MacAddress, type Station } from '../../src/radio/driver.ts';
import { formatMac } from '../../src/radio/mac.ts';
import { FakeBoard, MSG_LINK, MSG_RX_ETH, MSG_RX_MGMT, linkPayload, rxEthPayload, rxMgmtPayload } from './esp32-fake-board.ts';

const HOST = Uint8Array.from([0x00, 0x19, 0xc5, 0xaa, 0xbb, 0xcc]) as MacAddress;
const OUR_MAC = Uint8Array.from([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]) as MacAddress;
const KEY = Uint8Array.from({ length: 16 }, (_, i) => i);
const SSID = new TextEncoder().encode('0123456789abcdef0123456789abcdef');
/** The shape `@sv-chain/ldn` expects in an advertisement: a vendor Action frame body. */
const ADVERT = Uint8Array.from([0x7f, 0x00, 0x22, 0xaa, 0x01, 0x02, 0x03, 0x04]);

function hex(data: Uint8Array): string {
  return Buffer.from(data).toString('hex');
}

async function openStation(board: FakeBoard): Promise<{ driver: Esp32RadioDriver; station: Station }> {
  // 20 ms, not the 500 ms a board gets: the fake answers at once, and the first HELLO is always
  // swallowed by the boot banner, so every open here pays one timeout.
  const driver = await Esp32RadioDriver.open({ serial: board, helloTimeoutMs: 20 });
  return { driver, station: await driver.openStation() };
}

/** One console advertising a lobby on channel 6. */
const LOBBY = { channel: 6, rssi: -62, source: HOST, body: ADVERT };

test('the link survives boot text, split reads and a wrong checksum, and still says hello', async () => {
  const board = new FakeBoard();
  const link = await Esp32Link.open(board, { helloTimeoutMs: 20 });
  assert.equal(link.info.version, 1);
  assert.equal(link.info.text, 'pokeldn-radio esp32c3 version=1.9.3 idf=v5.3');
  await link.close();
});

test('a board speaking another protocol version is refused by name', async () => {
  const board = new FakeBoard({ protocolVersion: 2 });
  await assert.rejects(Esp32Link.open(board, { helloTimeoutMs: 20 }), /board speaks protocol 2, host speaks 1/);
});

test('scan hops the channels it was given, skips 5 GHz, and reports the advertisement', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    const results = await station.scan({ channels: [1, 6, 11, 36], dwellMs: 5 });
    const visited = board.commandsOf(CMD_CHANNEL).map((c) => c.payload[0]);
    assert.deepEqual(visited, [1, 6, 11], 'channel 36 is above the board\'s 2.4 GHz range');
    assert.equal(board.commandsOf(CMD_STOP).length, 1, 'CHANNEL is refused unless the board is idle');

    assert.equal(results.length, 1);
    assert.equal(formatMac(results[0]!.bssid), formatMac(HOST));
    assert.equal(results[0]!.channel, 6);
    assert.equal(results[0]!.signal, -62);
    const vendor = results[0]!.elements.find((e) => e.id === 221);
    assert.ok(vendor, 'the advertisement body rides under WLAN_EID_VENDOR_SPECIFIC');
    assert.equal(hex(vendor.bytes), hex(ADVERT));
  } finally {
    await station.close();
    await driver.close();
  }
});

test('associate sends nothing; the pairwise key is what joins, and carries the key with it', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    assert.equal(board.commandsOf(CMD_STA_JOIN).length, 0, 'the key has not arrived yet');

    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });
    const joins = board.commandsOf(CMD_STA_JOIN);
    assert.equal(joins.length, 1);
    // The payload is checked whole, against the builder the Python diff already pinned — with
    // the two fields the station chose for itself read back out of it rather than assumed.
    const sent = joins[0]!.payload;
    const mac = sent.subarray(55, 61) as MacAddress;
    assert.equal(
      hex(sent),
      hex(staJoinPayload({ channel: 6, bssid: HOST, ssid: SSID, key: KEY, mac })),
      'the join carries no power byte: the default leaves the board at its own maximum, as pokeldn does',
    );
    assert.notEqual(mac[0]! & 0x02, 0, 'the address we join under is locally administered');
    assert.equal(mac[0]! & 0x01, 0, 'and unicast');

    // The board reports the address it actually used; that is what everything above reads.
    assert.equal(formatMac(station.address), formatMac(OUR_MAC));
    assert.equal(station.hostAddress && formatMac(station.hostAddress), formatMac(HOST));

    // The group key needs no second command: the board installed both from STA_JOIN.
    await station.setKey({ data: KEY, index: 1, cipher: 0x000f_ac04, type: 'group' });
    assert.equal(board.commandsOf(CMD_STA_JOIN).length, 1);
  } finally {
    await station.close();
    await driver.close();
  }
});

test('a group key offered before the pairwise one is refused, not joined with', async () => {
  // @sv-chain/ldn installs pairwise then group. If that order ever changed, joining with the group
  // key would associate with a key the console cannot read — a failure that looks like a bad
  // password, not like a bug here. So it is refused by name instead.
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await assert.rejects(
      station.setKey({ data: KEY, index: 1, cipher: 0x000f_ac04, type: 'group' }),
      /takes the pairwise key first/,
    );
    assert.equal(board.commandsOf(CMD_STA_JOIN).length, 0);
  } finally {
    await station.close();
    await driver.close();
  }
});

test('a join the board refuses fails by name and puts the board back to idle', async () => {
  const board = new FakeBoard({ joinSucceeds: false, joinFailureReason: 0xc9, advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    const stopsBefore = board.commandsOf(CMD_STOP).length;
    await station.associate({ ssid: SSID, channel: 6 });
    await assert.rejects(
      station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' }),
      /could not join: reason 0xc9/,
    );
    assert.equal(board.commandsOf(CMD_STOP).length, stopsBefore + 1, 'a refused join leaves the board connecting');
  } finally {
    await station.close();
    await driver.close();
  }
});

test('with no BSSID and nothing heard, associate says what is missing instead of guessing', async () => {
  const board = new FakeBoard();
  const { driver, station } = await openStation(board);
  try {
    await assert.rejects(station.associate({ ssid: SSID, channel: 6 }), /heard no advertisement on channel 6/);
  } finally {
    await station.close();
    await driver.close();
  }
});

test('with two advertisers on one channel, associate names both rather than picking one', async () => {
  const other = Uint8Array.from([0x00, 0x19, 0xc5, 0x11, 0x22, 0x33]);
  const board = new FakeBoard({ advertisers: [LOBBY, { channel: 6, rssi: -70, source: other, body: ADVERT }] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await assert.rejects(station.associate({ ssid: SSID, channel: 6 }), /channel 6 had 2: 00:19:c5:aa:bb:cc, 00:19:c5:11:22:33/);
    // And naming one explicitly works.
    await station.associate({ ssid: SSID, channel: 6, bssid: HOST });
  } finally {
    await station.close();
    await driver.close();
  }
});

test('frames go out as ETH_TX and come back from RX_ETH, LDN and IPv4 alike', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });

    const body = Uint8Array.from([0xde, 0xad, 0xbe, 0xef]);
    await station.send({ source: station.address, target: HOST, etherType: ETH_P_LDN, payload: body });
    const sent = board.commandsOf(CMD_ETH_TX);
    assert.equal(sent.length, 1);
    assert.equal(hex(sent[0]!.payload.subarray(0, 6)), hex(HOST));
    assert.equal(hex(sent[0]!.payload.subarray(6, 12)), hex(OUR_MAC));
    assert.equal(hex(sent[0]!.payload.subarray(12, 14)), '88b7');
    assert.equal(hex(sent[0]!.payload.subarray(14)), hex(body));

    const inbound: { etherType: number; payload: string; source: string }[] = [];
    const reading = (async () => {
      for await (const frame of station.frames()) {
        inbound.push({ etherType: frame.etherType, payload: hex(frame.payload), source: formatMac(frame.source) });
        if (inbound.length === 2) return;
      }
    })();
    board.emit(MSG_RX_ETH, rxEthPayload(OUR_MAC, HOST, ETH_P_LDN, Uint8Array.from([1, 2, 3])));
    board.emit(MSG_RX_ETH, rxEthPayload(OUR_MAC, HOST, ETH_P_IPV4, Uint8Array.from([4, 5, 6, 7])));
    await reading;
    assert.deepEqual(inbound, [
      { etherType: ETH_P_LDN, payload: '010203', source: formatMac(HOST) },
      { etherType: ETH_P_IPV4, payload: '04050607', source: formatMac(HOST) },
    ]);
  } finally {
    await station.close();
    await driver.close();
  }
});

test('an advertisement heard while joined arrives as an action event', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });

    const events: unknown[] = [];
    const reading = (async () => {
      for await (const event of station.events()) {
        events.push(event);
        if (events.length === 1) return;
      }
    })();
    board.emit(MSG_RX_MGMT, rxMgmtPayload(6, -58, HOST, ADVERT));
    await reading;
    assert.deepEqual(events, [{ kind: 'action', from: HOST, frequency: 2437, body: ADVERT }]);
  } finally {
    await station.close();
    await driver.close();
  }
});

test('a link the board drops ends both streams, with the reason it gave', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });

    const events: { kind: string; reason?: number }[] = [];
    const framesEnded = (async () => {
      for await (const _frame of station.frames()) void _frame;
      return 'ended';
    })();
    const reading = (async () => {
      for await (const event of station.events()) {
        events.push(event as { kind: string; reason?: number });
        return;
      }
    })();
    board.emit(MSG_LINK, linkPayload(false, 0x0008, OUR_MAC));
    await reading;
    assert.deepEqual(events, [{ kind: 'disassociated', reason: 8 }]);
    assert.equal(await framesEnded, 'ended', 'a dropped link must not look like an idle one');
  } finally {
    await station.close();
    await driver.close();
  }
});

test('the board being unplugged reads as a disassociation, not as silence', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });

    const events: { kind: string }[] = [];
    const reading = (async () => {
      for await (const event of station.events()) {
        events.push(event as { kind: string });
        return;
      }
    })();
    board.unplug(new Error('ENODEV'));
    await reading;
    assert.deepEqual(events, [{ kind: 'disassociated', reason: undefined }]);
  } finally {
    await driver.close().catch(() => {});
  }
});

test('disassociate stops the board, and send afterwards is refused', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });
    const stopsBefore = board.commandsOf(CMD_STOP).length;
    await station.disassociate();
    assert.equal(board.commandsOf(CMD_STOP).length, stopsBefore + 1);
    await assert.rejects(
      station.send({ source: OUR_MAC, target: HOST, etherType: ETH_P_LDN, payload: new Uint8Array(4) }),
      /not associated/,
    );
  } finally {
    await driver.close();
  }
});

test('the watchdog is fed on firmware that watches, and left alone on firmware that does not', async () => {
  const watching = new FakeBoard({ infoText: 'pokeldn-radio esp32c3 version=1.9.3' });
  const older = new FakeBoard({ infoText: 'pokeldn-radio esp32 version=1.3.0' });
  const a = await Esp32Link.open(watching, { helloTimeoutMs: 20 });
  const b = await Esp32Link.open(older, { helloTimeoutMs: 20 });
  try {
    // One ALIVE goes out a second; 1.2 s is one tick plus room for the fake line's own delays.
    await new Promise((resolve) => setTimeout(resolve, 1200));
    assert.ok(watching.commandsOf(CMD_ALIVE).length >= 1, 'the board leaves the network after 5 s of host silence');
    assert.equal(older.commandsOf(CMD_ALIVE).length, 0, 'firmware below 1.4.0 does not know the command');
  } finally {
    await a.close();
    await b.close();
  }
});

test('a scan after a join works: the station goes back to idle first', async () => {
  // The failure this guards against is the one pokeldn's ESP32 notes records: CHANNEL is refused
  // while the board is still connecting, so a second scan has to send STOP before it hops.
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const { driver, station } = await openStation(board);
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });
    const stopsBefore = board.commandsOf(CMD_STOP).length;

    const again = await station.scan({ channels: [6], dwellMs: 5 });
    assert.equal(board.commandsOf(CMD_STOP).length, stopsBefore + 1);
    assert.equal(again.length, 1);
  } finally {
    await station.close();
    await driver.close();
  }
});
