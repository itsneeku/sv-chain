// Verify the original SDK entry points used by owned native worker frames.
const code = require('./thread-code.json').functions;
const {SENTINEL, MAIN_GADGETS} = require('../../shared/frames.cjs');
// Violet: was SmileBASIC CancelSynchronization svc wrapper 0x158414, now 0x3cd8f0
// (Ghidra /v4.0.0/sdk @0x71003cd8f0: svc #0x19; caller CancelWait).
const cancelCode = Object.freeze({offset: 0x3cd8f0, bytes: '210300d4c0035fd6'});
const names = ['create', 'join', 'current', 'longjmp', 'multipop',
  'normalizeStatus', 'equal64', 'and32', 'decrement64', 'subtract8', 'scaleBool8', 'identity64',
  'identityArgument2',
  'load64', 'load32', 'store64', 'store32',
  'memoryEqualValue64', 'memoryEqual64', 'memoryNonzero64', 'memoryZero64',
  'memoryNonzero32', 'memoryZero32', 'memoryLessThan64',
  'addMemory64',
  'memcpy', 'exit',
  'tryWait', 'tryWaitImplementation', 'sleep'];

function verificationEntries() {
  return names.map(name => ({expected: code[name], label: name}));
}

function mainVerificationEntries() {
  return Object.entries(MAIN_GADGETS).map(([name, gadget]) =>
    ({offset: gadget.offset, bytes: gadget.bytes, label: 'main ' + name}));
}

async function verifyWorkerCode(session) {
  await session.verifyCodeMany(verificationEntries(), code.memcpy);
  const {live} = require('./rpc.cjs');
  for (const entry of mainVerificationEntries())
    await session.rpc.verifyFunction(live.main + entry.offset,
      Buffer.from(entry.bytes, 'hex'));
  await session.record({operation: 'workerCodeVerified'});
}
module.exports = {verifyWorkerCode, verificationEntries,
  mainVerificationEntries, code, cancelCode, SENTINEL};
