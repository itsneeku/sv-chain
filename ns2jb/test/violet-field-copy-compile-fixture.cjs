// Offline compile/audit fixture for the PRODUCTION Stage-2 field-copy machine
// and persistent worker-pool programs (doc 25 §7.1/§7.3). Builds the real
// fieldCopyMachine.create(...).prepareProgram(workerPool) program and the real
// stage2-worker-pool buildProgram program, compiles both with buildVMProgram,
// then emits their VMFrame frames + audit results for the Python gate.
const {buildVMProgram} = require('../engine/shared/vm-program.cjs');
const {buildVMFrame} = require('../engine/shared/vm-frame.cjs');
const {auditVMArena} = require('../engine/shared/vm-arena.cjs');
const {buildResidentCore, lowerResidentProgram} =
  require('../engine/shared/resident-vm.cjs');
const {buildProgram: buildWorkerProgram} =
  require('../engine/switch2/memory/stage2-worker-pool.cjs');
const fieldCopyMachine =
  require('../engine/switch2/memory/stage2-field-copy-machine.cjs');
const functions = require('../engine/shared/sdk-functions.json');
const code = require('../engine/switch2/app/thread-code.json').functions;
const eventCode = require('../engine/switch2/app/event-code.json').functions;
const {SENTINEL} = require('../engine/shared/frames.cjs');
const {
  CLAIM_ACCOUNTING, FINAL_ACCOUNTING, RESET_ACCOUNTING,
} = require('../engine/switch2/memory/stage2-placement-accounting.cjs');

const sdk = 0x4010000000, main = 0x3010000000;
const base = 0x5010000000;
const b = 0x500000000;
const gate = offset => b + offset;
const gates = [gate(0x3000), gate(0x3070), gate(0x30b0), gate(0x3090)];
const completionGates = [gate(0x50000), gate(0x50100)];
const poolResultBanks = [gate(0x4a000), gate(0x4b000)];
const poolCompletionResultBanks = [gate(0x4d000), gate(0x4e000)];
const poolSentinel = gate(0x4c000);
const poolResultBytes = 0x100;
const waveSummaryBase = b + 0x1890000;
const role = offset => ({
  startOffset: offset, endOffset: offset + 8,
  replyOffset: offset + 16, transportOffset: offset + 32,
});
const layout = {
  workers: [{resultOffset: 0x0}, {resultOffset: 0x100}],
  byRole: {
    commit: role(0x0100), guard0: role(0x0140), guard1: role(0x0180),
    guard2: role(0x01c0), trigger: role(0x0200), trigger1: role(0x0240),
    release: role(0x0280), guardAccountingReset: role(0x02c0),
    claimAccounting: role(0x0300), guardAccounting: role(0x0340),
  },
  ipc: [
    {role: 'trigger', replyOffset: 0x200 + 16, transportOffset: 0x200 + 32,
      step: {args: [gate(0x30000)]}},
    {role: 'trigger1', replyOffset: 0x240 + 16, transportOffset: 0x240 + 32,
      step: {args: [gate(0x30800)]}},
  ],
  replyBytes: 8,
  guardOffset: 0x400,
  memoryOffset: 0x500,
  memoryTransportOffset: 0x600,
};
const call = (offset, args = [0, 0, 0, 0], name) =>
  ({function: sdk + offset, args, name});
const summaryCopy = (destination, source, bytes, name) => ({
  ...call(0x581bd0, [destination, source, bytes, 0], name),
  discardResult: true,
});
const makeWaveSummaryCalls = resultBank => [
  summaryCopy(waveSummaryBase, resultBank, poolResultBytes, 'gather-results'),
  summaryCopy(waveSummaryBase + 0x400, gate(0x2a08), 32, 'gather-guard'),
  {...call(functions.send.offset, [gate(0x48000), 4096, gate(0x60000), 0],
    'post-memory-send'),
    saveResultTo: waveSummaryBase + 0x600},
  summaryCopy(waveSummaryBase + 0x500, gate(0x48000), 256, 'gather-memory'),
];
const requests = Array.from({length: 5}, (_, i) => gate(0x10000 + i * 4096));
const maxFieldSequence = 4;
const commitWrites = Array.from({length: 16}, (_, index) =>
  ({offset: index * 0x4000, size: 1}));
const raceLayout = {
  field: {
    stateBase: gate(0x2000000),
    residentTableBase: b + 0x2400000,
    residentTableLimit: b + 0x2700000,
    requestTemplate: gate(0x2010000),
    dirtyRequest: gate(fieldCopyMachine.DIRTY_BANK_OFFSETS.request),
    dirtyTemplate: gate(fieldCopyMachine.DIRTY_BANK_OFFSETS.template),
    dirtyTransport: gate(fieldCopyMachine.DIRTY_BANK_OFFSETS.transport),
    openRequest: gate(0x2022000), openTemplate: gate(0x2023000),
    filename: gate(0x2024000), payloads: gate(0x2030000),
    descriptors: gate(0x2033800), phaseReadRequest: gate(0x2035000),
    phaseReadTemplate: gate(0x2036000), phaseReadOutput: gate(0x2037000),
    phaseReadExpected: gate(0x2037010),
    waveOutcomes: gate(fieldCopyMachine.DIRTY_BANK_OFFSETS.waveOutcomes),
  },
  gates, startGates: [gate(0x3000), gate(0x3070)], completionGates,
  pool: {stopFlag: gate(0x2a28), resultBanks: poolResultBanks,
    completionResultBanks: poolCompletionResultBanks,
    sentinel: poolSentinel, resultBytes: poolResultBytes},
  summary: {base: waveSummaryBase, layout, copy: summaryCopy,
    gather: makeWaveSummaryCalls, guardOffset: layout.guardOffset,
    memoryOffset: layout.memoryOffset,
    memoryTransportOffset: layout.memoryTransportOffset},
  memory: {request: gate(0x48000), template: gate(0x49000)},
  guard: {
    completedFlag: gate(0x2a08), completedDecision: gate(0x2a0c),
    resetExpectedFree: gate(0x2a80),
    resetAccountingCharge: RESET_ACCOUNTING.charge,
    claimExpectedFree: gate(0x2a68),
    claimExpectedTransientD0: gate(0x2a70),
    claimAccountingCharge: CLAIM_ACCOUNTING.charge,
    guardExpectedFree: gate(0x2a40),
    guardExpectedTransient70: gate(0x2a48),
    guardExpectedTransientB0: gate(0x2a50),
    guardExpectedTransientD0: gate(0x2a78),
    guardAccountingCharge: FINAL_ACCOUNTING.charge,
    claimAccountingResultOffset: 0x100 + 0x40,
    guardAccountingResultOffset: 0x100 + 0x50,
  },
  requests: {
    addresses: requests,
    indices: {commit: 0, guard0: 1, guard1: 2, guard2: 3, trigger: 4},
    triggerInput: gate(0x30000),
    compoundTriggerFlag: gate(0x2a58),
    compoundTriggerRunFlag: gate(0x2a60),
    compoundTriggerInputs: Array.from({length: maxFieldSequence},
      (_, index) => gate(0x30000) + index * 0x800),
    compoundTriggerRequests: [requests[4],
      ...Array.from({length: maxFieldSequence - 1},
        (_, index) => gate(0x34000 + index * 0x1000))],
    compoundTriggerTemplates: [requests[4],
      ...Array.from({length: maxFieldSequence - 1},
        (_, index) => gate(0x3a000 + index * 0x1000))],
    reservationReleaseBase: gate(0x1f00000),
    reservationReleaseTemplate: gate(0x1fa0000),
    claimAccountingBuffer: gate(0x1c000),
    guardAccountingBuffer: gate(0x1d000),
  },
};
const events = {code: eventCode};
const workerPool = {startGates: [gate(0x3000), gate(0x3070)]};
const workerPlan = [
  {function: sdk + eventCode.wait.offset, args: [gate(0x3000), 0, 0, 0]},
  {function: sdk + code.identity64.offset, args: [1, 0, 0, 0]},
  {function: sdk + eventCode.signal.offset, args: [gate(0x50000), 0, 0, 0]},
];

async function buildFieldCopyFixture(options = {}) {
  const s = {write: async () => {}};
  const fieldCompiler = fieldCopyMachine.create({
    s, live: {sdk}, code, events, b, root: gate(0x60000), saved: gate(0x61000),
    writeData: gate(0x1000000), filename: 'compile-fixture', plannerCycle: 1,
    commitWrites, fieldCopyAttemptFactor: 2, maxFieldSequence,
    reservationAccountingPollDelayMs: 1,
    memorySettlePolls: options.memorySettlePolls ?? 2,
    memorySettleIntervalMs: options.memorySettleIntervalMs ?? 1,
    call, raceLayout,
  });
  const prepared = await fieldCompiler.prepareProgram(workerPool);
  const stateBase = raceLayout.field.stateBase;
  const tableBase = raceLayout.field.residentTableBase;
  const fieldCompiled = buildVMProgram({
    sdk, code, stateBase, tableBase, program: prepared.program,
  });
  const fieldBuilt = buildVMFrame(base, sdk, main, fieldCompiled, code);
  const resident = lowerResidentProgram({
    compiled: fieldCompiled, sdk, code, base: tableBase,
    limit: raceLayout.field.residentTableLimit, stateBase,
  });
  const core = buildResidentCore({
    base: base + 0x400000, limit: 0xd0000, sdk, main, code,
    stateBase: base + 0x440000, tableBase: base + 0x441000,
    returnContext: base + 0x480000,
  });
  const workerProgram = buildWorkerProgram({
    sdk, code, eventCode, plan: workerPlan,
    startGates: [gate(0x3000), gate(0x3070)],
    completionGate: gate(0x50000), stopFlag: gate(0x2a28),
    resultBases: [gate(0x4a000), gate(0x4b000)],
    completionResultBases: poolCompletionResultBanks,
  });
  const workerCompiled = buildVMProgram({
    sdk, code, stateBase: gate(0x2800000), tableBase: gate(0x2900000),
    program: workerProgram,
  });
  const workerBuilt = buildVMFrame(base + 0x1000000, sdk, main,
    workerCompiled, code);
  const fieldAudit = auditVMArena(fieldBuilt.frame, fieldBuilt.proof.arena);
  const workerAudit = auditVMArena(workerBuilt.frame, workerBuilt.proof.arena);
  const words = buffer => {
    const out = [];
    for (let offset = 0; offset < buffer.length; offset += 8)
      out.push(buffer.readBigUInt64LE(offset).toString());
    return out;
  };
  const data = {
    field: {
      bytes: fieldBuilt.frame.length,
      rows: fieldCompiled.rows.length,
      instructions: fieldCompiled.proof.instructions,
      reusableBlocks: fieldCompiled.proof.reusableBlocks,
      islandBlocks: fieldBuilt.proof.islandReusableBlocks,
      stacklessBlocks: fieldBuilt.proof.stacklessReusableBlocks,
      audit: fieldAudit,
      distinctWords: [...new Set(words(fieldBuilt.frame))],
      residentRows: resident.rows,
      coreBytes: core.frame.length,
    },
    worker: {
      bytes: workerBuilt.frame.length,
      rows: workerCompiled.rows.length,
      audit: workerAudit,
      distinctWords: [...new Set(words(workerBuilt.frame))],
    },
    probes: {
      sdk, main,
      multipop: sdk + code.multipop.offset,
      brX6: main + 0x2011b0,
      stp: main + 0x235e60,
      str: main + 0x1751f0,
      // Dead SmileBASIC-thread gadget addresses (removed from thread-code.json;
      // probes stay literal so the gate still catches them in production frames).
      call4: sdk + 0x1cad8c,
      loadTable: sdk + 0x2b77fc,
      saveResult64: sdk + 0x34bf18,
      discardResult64: sdk + 0x1d5c,
      callX19: sdk + 0x180e84,
    },
  };
  return {data, fieldCompiler, fieldCompiled, fieldBuilt, sdk, main, b, gate,
    raceLayout, code, events};
}

module.exports = {buildFieldCopyFixture};
if (require.main === module) {
  buildFieldCopyFixture().then(({data}) => {
    process.stdout.write(JSON.stringify(data));
  }).catch(error => {console.error(error); process.exit(1);});
}
