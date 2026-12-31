// The station probe is the part of `sv-chain doctor` that touches a card, so it is driven here
// against `FakeKernel` rather than hardware: the fake sees the real bytes `nl80211.ts` puts on
// the socket, and each test scripts the answer a particular kind of card would give.
//
// Worst case first, as the fake itself insists: an unscripted request hangs rather than quietly
// succeeding, so a probe that sent a command these tests did not account for would time out.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FakeKernel,
  NLM_F_MULTI,
  ackFor,
  attr,
  bytes,
  doneFor,
  errorFor,
  familyReply,
  genlPayload,
  nlmsg,
  u32,
  type FakeRequest,
  NL80211_FAMILY_ID,
  GENL_ID_CTRL,
} from './fake-kernel.ts';
import { probeStationPath, verdictFor, type ProbeStep } from '../../src/radio/station-probe.ts';
import {
  NL80211_CMD_GET_WIPHY,
  NL80211_CMD_NEW_INTERFACE,
  NL80211_CMD_DEL_INTERFACE,
  NL80211_CMD_NEW_KEY,
  NL80211_CMD_SET_STATION,
  NL80211_CMD_CONNECT,
  NL80211_CMD_DISCONNECT,
  NL80211_CMD_REGISTER_FRAME,
} from '../../src/radio/nl80211.ts';

const NL80211_ATTR_WIPHY = 1;
const NL80211_ATTR_WIPHY_NAME = 2;
const NL80211_ATTR_IFINDEX = 3;
const NL80211_ATTR_MAC = 6;
const WIPHY_INDEX = 0;
const IFINDEX = 42;

function text(s: string): Uint8Array {
  return bytes(new TextEncoder().encode(s), new Uint8Array(1));
}

/** The GET_WIPHY dump the probe starts with, naming one phy. */
function wiphyDump(request: FakeRequest, phy: string): Uint8Array[] {
  const payload = genlPayload(
    NL80211_CMD_GET_WIPHY,
    bytes(attr(NL80211_ATTR_WIPHY, u32(WIPHY_INDEX)), attr(NL80211_ATTR_WIPHY_NAME, text(phy))),
  );
  return [nlmsg(NL80211_FAMILY_ID, NLM_F_MULTI, request.seq, payload), doneFor(request)];
}

/** NEW_INTERFACE's reply: the ifindex and hardware address the probe reads back. */
function newInterfaceReply(request: FakeRequest): Uint8Array[] {
  const payload = genlPayload(
    NL80211_CMD_NEW_INTERFACE,
    bytes(attr(NL80211_ATTR_IFINDEX, u32(IFINDEX)), attr(NL80211_ATTR_MAC, new Uint8Array([2, 0, 0, 0, 0, 9]))),
  );
  return [nlmsg(NL80211_FAMILY_ID, 0, request.seq, payload), ackFor(request)];
}

/**
 * A kernel that answers every command the probe sends. `refuse` overrides one command with an
 * error, which is how each card type below is modelled.
 */
function card(phy: string, refuse: Map<number, { code: number; message?: string }> = new Map()): FakeKernel {
  return new FakeKernel((request) => {
    if (request.type === GENL_ID_CTRL) return familyReply(request);
    const cmd = request.payload[0] ?? 0;

    const refusal = refuse.get(cmd);
    if (refusal) return [errorFor(request, refusal.code, refusal.message !== undefined ? { message: refusal.message } : {})];

    switch (cmd) {
      case NL80211_CMD_GET_WIPHY:
        return wiphyDump(request, phy);
      case NL80211_CMD_NEW_INTERFACE:
        return newInterfaceReply(request);
      case NL80211_CMD_CONNECT:
      case NL80211_CMD_DISCONNECT:
      case NL80211_CMD_NEW_KEY:
      case NL80211_CMD_REGISTER_FRAME:
      case NL80211_CMD_SET_STATION:
      case NL80211_CMD_DEL_INTERFACE:
        return [ackFor(request)];
      default:
        return []; // unscripted: hang, rather than quietly succeed
    }
  });
}

function step(report: { steps: readonly ProbeStep[] }, command: string): ProbeStep {
  const found = report.steps.find((s) => s.command === command);
  assert.ok(found, `no ${command} step in ${report.steps.map((s) => s.command).join(', ')}`);
  return found!;
}

/** Which nl80211 commands the fake actually received, in order. */
function commandsSent(kernel: FakeKernel): number[] {
  return kernel.requests.filter((r) => r.type === NL80211_FAMILY_ID).map((r) => r.payload[0] ?? 0);
}

test('a card that accepts everything reports every step ok and the vif is removed again', async () => {
  const kernel = card('phy0');
  const report = await probeStationPath('phy0', kernel);

  assert.deepEqual(
    report.steps.map((s) => s.verdict),
    ['ok', 'ok', 'ok', 'ok', 'ok'],
  );
  assert.match(report.verdict, /accepted every step/);

  const sent = commandsSent(kernel);
  assert.ok(sent.includes(NL80211_CMD_CONNECT), 'the probe must really issue CONNECT');
  assert.ok(sent.includes(NL80211_CMD_DISCONNECT), 'and must not leave the connect attempt running');
  // Whatever happened, the interface it made is taken away again.
  assert.equal(sent.at(-1), NL80211_CMD_DEL_INTERFACE);
});

test('a FullMAC card refusing CONTROL_PORT_OVER_NL80211 is named as the reason, in words', async () => {
  const EOPNOTSUPP = -95;
  const kernel = card(
    'phy0',
    new Map([[NL80211_CMD_CONNECT, { code: EOPNOTSUPP, message: 'control port over nl80211 is not supported' }]]),
  );
  const report = await probeStationPath('phy0', kernel);

  const connect = step(report, 'NL80211_CMD_CONNECT');
  assert.equal(connect.verdict, 'failed');
  // The ext-ack sentence is the useful part, so it has to survive into the report.
  assert.match(connect.error!, /EOPNOTSUPP \(-95\)/);
  assert.match(connect.error!, /control port over nl80211 is not supported/);
  assert.match(connect.meaning, /FullMAC/);
  assert.match(report.verdict, /will not work/);

  // A refused CONNECT does not stop the probe: the remaining steps still run, so one report
  // says everything that is wrong rather than only the first thing.
  assert.equal(report.steps.length, 5);
});

test('"no such station" from the two steps that need a peer is inconclusive, not a failure', async () => {
  const ENOENT = -2;
  const kernel = card(
    'phy0',
    new Map([
      [NL80211_CMD_NEW_KEY, { code: ENOENT }],
      [NL80211_CMD_SET_STATION, { code: ENOENT }],
    ]),
  );
  const report = await probeStationPath('phy0', kernel);

  assert.equal(step(report, 'NL80211_CMD_NEW_KEY').verdict, 'inconclusive');
  assert.equal(step(report, 'NL80211_CMD_SET_STATION').verdict, 'inconclusive');
  assert.match(report.verdict, /need a real console to settle/);
});

test('being refused for lack of privilege says so instead of blaming the card', async () => {
  const EPERM = -1;
  const kernel = card('phy0', new Map([[NL80211_CMD_NEW_INTERFACE, { code: EPERM }]]));
  const report = await probeStationPath('phy0', kernel);

  // Without an interface there is nothing to run the rest against, so the probe stops there.
  assert.equal(report.steps.length, 1);
  assert.equal(report.steps[0]!.verdict, 'inconclusive');
  assert.match(report.verdict, /lack of privilege/);
});

test('EBUSY on the interface points at whatever else is using the card', async () => {
  const EBUSY = -16;
  const kernel = card('phy0', new Map([[NL80211_CMD_NEW_INTERFACE, { code: EBUSY }]]));
  const report = await probeStationPath('phy0', kernel);

  assert.equal(report.steps[0]!.verdict, 'failed');
  assert.match(report.steps[0]!.meaning, /--phy/);
});

test('verdictFor reports every failed step, not only the first', () => {
  const steps: ProbeStep[] = [
    { command: 'NL80211_CMD_CONNECT', purpose: '', verdict: 'failed', meaning: 'first reason' },
    { command: 'NL80211_CMD_NEW_KEY', purpose: '', verdict: 'failed', meaning: 'second reason' },
    { command: 'NL80211_CMD_REGISTER_FRAME', purpose: '', verdict: 'ok', meaning: '' },
  ];
  const verdict = verdictFor(steps);
  assert.match(verdict, /NL80211_CMD_CONNECT, NL80211_CMD_NEW_KEY/);
  assert.match(verdict, /first reason/);
});
