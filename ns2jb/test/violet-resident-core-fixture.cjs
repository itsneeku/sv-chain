// Offline fixture for the doc-26 Gate B unicorn test: builds the REAL
// resident VM core with buildResidentCore plus a 3-row program to interpret,
// for the addresses given on argv (JSON {base, sdk, main, resumeContext}).
const {buildVMProgram} = require('../engine/shared/vm-program.cjs');
const {buildResidentCore, lowerResidentProgram, invocationState} =
  require('../engine/shared/resident-vm.cjs');
const code = require('../engine/switch2/app/thread-code.json').functions;

const options = JSON.parse(process.argv[2]);
const {base, sdk, main, resumeContext} = options;
const coreStateBase = base + 0x400000;
const coreTableBase = base + 0x410000;
const rowsBase = base + 0x420000;
const userStateBase = base + 0x430000;

const core = buildResidentCore({
  base, limit: 0xd0000, sdk, main, code,
  stateBase: coreStateBase, tableBase: coreTableBase, returnContext: resumeContext,
});

const identity = sdk + code.identity64.offset;
const userState = Buffer.alloc(0x40);
userState.writeBigUInt64LE(0x1111111111111111n, 0x10);
const program = {
  state: userState,
  entry: 'first',
  prefix: [{function: identity, args: [0x1111, 0, 0, 0], name: 'row0'}],
  blocks: {
    first: {
      test: {function: identity, args: [1, 0, 0, 0], name: 'row1'},
      normalized: true, zero: 'done', nonzero: 'done',
    },
    done: {
      calls: [{function: identity, args: [0x3333, 0, 0, 0], name: 'row2'}],
    },
  },
};
const compiled = buildVMProgram({
  sdk, code, stateBase: userStateBase, tableBase: rowsBase, program,
});
const lowered = lowerResidentProgram({
  compiled, sdk, code, base: rowsBase, limit: rowsBase + 0x10000,
  stateBase: userStateBase,
});
const coreInput = invocationState(lowered.entry);

process.stdout.write(JSON.stringify({
  base, sdk, main, resumeContext,
  addresses: {coreBase: base, coreStateBase, coreTableBase, rowsBase, userStateBase},
  core: {
    frameHex: core.frame.toString('hex'),
    stateHex: core.state.toString('hex'),
    tableHex: core.table.toString('hex'),
    entryContext: core.entryContext,
    frameBytes: core.frame.length,
    tableBytes: core.table.length,
    stateBytes: core.state.length,
  },
  rows: {
    imageHex: lowered.image.toString('hex'),
    entry: lowered.entry,
    rows: lowered.rows,
    sourceRows: lowered.sourceRows,
    terminals: lowered.terminals,
    stateHex: lowered.state.toString('hex'),
  },
  coreInputHex: coreInput.toString('hex'),
}));
