// The ESP32 UDP transport: the piece that lets the resident worker's plain-UDP leg reach the
// console over the board, where the Linux path binds a kernel socket it cannot. The unit tests
// drive the transport against a fake endpoint; the integration test drives the real one the station
// hands out, over `FakeBoard`.
//
// No board exists. This proves the demux and the framing agree with `pia/udp.ts`; it is not
// evidence a board delivers these datagrams.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Esp32RadioDriver } from '../../src/radio/esp32.ts';
import { Esp32UdpTransport, type Esp32LoopEndpoint } from '../../src/radio/esp32-udp.ts';
import { CMD_ETH_TX } from '../../src/radio/esp32-protocol.ts';
import { ETH_P_IPV4, type MacAddress, type Station } from '../../src/radio/driver.ts';
import { buildEthernetUdp, buildUdp, parseIpv4UdpFrame } from '../../src/pia/udp.ts';
import { FakeBoard, MSG_RX_ETH, rxEthPayload } from './esp32-fake-board.ts';

const HOST = Uint8Array.from([0x00, 0x19, 0xc5, 0xaa, 0xbb, 0xcc]) as MacAddress;
const OUR_MAC = Uint8Array.from([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]) as MacAddress;
const KEY = Uint8Array.from({ length: 16 }, (_, i) => i);
const SSID = new TextEncoder().encode('0123456789abcdef0123456789abcdef');
const ADVERT = Uint8Array.from([0x7f, 0x00, 0x22, 0xaa, 0x01, 0x02, 0x03, 0x04]);
const LOBBY = { channel: 6, rssi: -62, source: HOST, body: ADVERT };

const PC_IP = '169.254.9.2';
const CONSOLE_IP = '169.254.9.1';
const REPLY_PORT = 31337;
const LOOP_PORT = 40000;

function fakeEndpoint(): { endpoint: Esp32LoopEndpoint; sent: Uint8Array[]; emit: (eth: Uint8Array) => void } {
  const sent: Uint8Array[] = [];
  const listeners = new Set<(eth: Uint8Array) => void>();
  const endpoint: Esp32LoopEndpoint = {
    sendIpPacket: async (packet) => {
      sent.push(packet);
    },
    onEthernet: (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
  return { endpoint, sent, emit: (eth) => listeners.forEach((l) => l(eth)) };
}

function openTransport(endpoint: Esp32LoopEndpoint): Esp32UdpTransport {
  return new Esp32UdpTransport({ endpoint, localAddress: PC_IP, localPort: REPLY_PORT, remoteAddress: CONSOLE_IP, remotePort: LOOP_PORT });
}

test('send builds the IPv4/UDP packet pia/udp would, aimed at the console loop port', async () => {
  const { endpoint, sent } = fakeEndpoint();
  const transport = openTransport(endpoint);
  await transport.send(Uint8Array.of(1, 2, 3));
  assert.equal(sent.length, 1);
  assert.deepEqual([...sent[0]!], [...buildUdp(PC_IP, CONSOLE_IP, REPLY_PORT, LOOP_PORT, Uint8Array.of(1, 2, 3))]);
  await transport.close();
});

test('recv demuxes an inbound worker datagram and reports its UDP source port', async () => {
  const { endpoint, emit } = fakeEndpoint();
  const transport = openTransport(endpoint);
  const pending = transport.recv(1000);
  // A worker datagram: from the console's loop port to our reply port.
  emit(buildEthernetUdp(OUR_MAC, HOST, CONSOLE_IP, PC_IP, LOOP_PORT, REPLY_PORT, Uint8Array.of(9, 9)));
  const datagram = await pending;
  assert.ok(datagram);
  assert.equal(datagram.port, LOOP_PORT, 'the bootstrap tells a worker datagram from an ACK reply by this');
  assert.equal(datagram.address, CONSOLE_IP);
  assert.deepEqual([...datagram.data], [9, 9]);
  await transport.close();
});

test('recv keeps an ACK reply from an ephemeral port distinct from a worker datagram', async () => {
  const { endpoint, emit } = fakeEndpoint();
  const transport = openTransport(endpoint);
  const pending = transport.recv(1000);
  emit(buildEthernetUdp(OUR_MAC, HOST, CONSOLE_IP, PC_IP, 55123, REPLY_PORT, Uint8Array.of(4)));
  const datagram = await pending;
  assert.equal(datagram?.port, 55123, 'an ACK reply comes from an ephemeral console port, not the loop port');
  await transport.close();
});

test('a datagram to another port (the Pia session) is ignored', async () => {
  const { endpoint, emit } = fakeEndpoint();
  const transport = openTransport(endpoint);
  // The Pia session owns 12345; the transport must not swallow it.
  emit(buildEthernetUdp(OUR_MAC, HOST, CONSOLE_IP, PC_IP, LOOP_PORT, 12345, Uint8Array.of(1)));
  assert.equal(await transport.recv(30), null);
  await transport.close();
});

test('close ends a pending recv and stops listening', async () => {
  const { endpoint, emit } = fakeEndpoint();
  const transport = openTransport(endpoint);
  const pending = transport.recv(1000);
  await transport.close();
  assert.equal(await pending, null, 'a pending recv resolves null on close, never hangs');
  // Frames after close go nowhere.
  emit(buildEthernetUdp(OUR_MAC, HOST, CONSOLE_IP, PC_IP, LOOP_PORT, REPLY_PORT, Uint8Array.of(7)));
  assert.equal(await transport.recv(10), null);
});

test('the station hands out a transport that round-trips over the board', async () => {
  const board = new FakeBoard({ advertisers: [LOBBY] });
  const driver = await Esp32RadioDriver.open({ serial: board, helloTimeoutMs: 20 });
  const station: Station = await driver.openStation();
  try {
    await station.scan({ channels: [6], dwellMs: 5 });
    await station.associate({ ssid: SSID, channel: 6 });
    await station.setKey({ data: KEY, index: 0, cipher: 0x000f_ac04, type: 'pairwise' });

    const transport = (station as InstanceType<typeof import('../../src/radio/esp32.ts').Esp32Station>).openLoopTransport({
      localAddress: PC_IP,
      localPort: REPLY_PORT,
      remoteAddress: CONSOLE_IP,
      remotePort: LOOP_PORT,
    });

    // Outbound: the packet leaves as an ETH_TX whose Ethernet header targets the host and whose
    // IPv4/UDP is addressed console-ward.
    await transport.send(Uint8Array.of(7, 7, 7));
    const ethTx = board.commandsOf(CMD_ETH_TX);
    assert.equal(ethTx.length, 1);
    const frame = ethTx[0]!.payload;
    assert.deepEqual([...frame.subarray(0, 6)], [...HOST], 'the Ethernet frame targets the host');
    assert.deepEqual([...frame.subarray(6, 12)], [...OUR_MAC], 'sourced from our station');
    const parsed = parseIpv4UdpFrame(frame);
    assert.ok(parsed);
    assert.equal(parsed.srcPort, REPLY_PORT);
    assert.equal(parsed.dstPort, LOOP_PORT);
    assert.deepEqual([...parsed.payload], [7, 7, 7]);

    // Inbound: an RX_ETH frame carrying a UDP datagram to our reply port comes back out of recv.
    const pending = transport.recv(1000);
    board.emit(MSG_RX_ETH, rxEthPayload(OUR_MAC, HOST, ETH_P_IPV4, buildUdp(CONSOLE_IP, PC_IP, LOOP_PORT, REPLY_PORT, Uint8Array.of(5, 5))));
    const datagram = await pending;
    assert.equal(datagram?.port, LOOP_PORT);
    assert.deepEqual([...(datagram?.data ?? [])], [5, 5]);

    await transport.close();
  } finally {
    await station.close();
    await driver.close();
  }
});
