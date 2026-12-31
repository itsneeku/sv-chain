// Layout shared by the original and compact Switch 2 SmileBASIC RAW# wrappers.
const RAW_FRAME_OFFSET = 0x3e000;
const RAW_FRAME_BYTES = 0x250;
const RAW_CALL_SP_OFFSET = RAW_FRAME_OFFSET + 0x140;
const CALL4_AFTER_CALL = 0x1c;

const VIOLET_RESUME_BYTES = 0xb0;
const VIOLET_RESUME_MAGIC = 0x56524331;
// Offsets inside the jmp_buf that the sdk longjmp body (sdk+0x5ae034)
// restores.
const JMPBUF = Object.freeze({x19: 0x00, x29: 0x50, x30: 0x58, sp: 0x68});

const check = (ok, message) => {if (!ok) throw Error(message);};
const word = (bytes, offset) => bytes.readBigUInt64LE(offset);

function expectedRawWords(addresses, code) {
  const {scratch, sdk, got, memmove} = addresses;
  return new Map([
    [0x008, memmove],
    [0x010, got],
    [0x018, scratch + 0x880],
    [0x060, sdk + 0x11fd20],
    [0x0f8, sdk + 0x4bd90],
    [0x118, sdk + code.call4.offset],
    [0x1e8, sdk + code.saveResult64.offset],
    [0x220, scratch + 0x100],
    [0x228, scratch + 0x4030],
    [0x238, sdk + 0x31548],
    [0x240, scratch + 0x200],
  ]);
}

function verifyRawFrame(bytes, addresses, code) {
  check(Buffer.isBuffer(bytes) && bytes.length === RAW_FRAME_BYTES,
    'RAW context frame has the wrong size');
  for (const [offset, expected] of expectedRawWords(addresses, code)) {
    const observed = word(bytes, offset);
    check(observed === BigInt(expected),
      'RAW context frame differs at 0x' + offset.toString(16) +
      ` (expected 0x${expected.toString(16)}, got 0x${observed.toString(16)})`);
  }
  return true;
}

function returnContext(addresses, code) {
  const bytes = Buffer.alloc(0xb0);
  const pc = addresses.sdk + code.call4.offset + CALL4_AFTER_CALL;
  const sp = addresses.scratch + RAW_CALL_SP_OFFSET;
  bytes.writeBigUInt64LE(BigInt(pc), 0x58); // x30
  bytes.writeBigUInt64LE(BigInt(sp), 0x68);
  return {bytes, pc, sp};
}

function violetResumeContext(addresses) {
  check(Number.isSafeInteger(addresses.resumeContext) &&
    addresses.resumeContext % 16 === 0 &&
    addresses.resumeContext > addresses.scratch &&
    addresses.resumeContext + VIOLET_RESUME_BYTES <=
      addresses.scratch + 0x100000,
  'Transport did not declare a usable resident-VM resume context');
  return {address: addresses.resumeContext, stagedBy: 'transport'};
}

function verifyVioletResumeFrame(bytes, addresses, main) {
  // Either never staged (all zero) or a well-formed resume of a B-chain frame.
  if (bytes.every(byte => byte === 0)) return 'unstaged';
  const x19 = word(bytes, JMPBUF.x19), x30 = word(bytes, JMPBUF.x30),
    sp = word(bytes, JMPBUF.sp);
  check(x30 === BigInt(main + 0x235e60) || x30 === BigInt(main + 0x1751f0),
    'Resume context does not return through a known result store');
  check(sp % 16n === 0n && sp >= BigInt(addresses.scratch + 0x80000) &&
    sp < BigInt(addresses.scratch + 0xEFF00),
  'Resume context stack pointer is outside the transport B region');
  check(x19 >= BigInt(addresses.scratch + 0x4300) &&
    x19 < BigInt(addresses.scratch + 0x28308),
  'Resume context result slot is outside the response region');
  return 'staged';
}

module.exports = {RAW_FRAME_OFFSET, RAW_FRAME_BYTES, RAW_CALL_SP_OFFSET,
  CALL4_AFTER_CALL, VIOLET_RESUME_BYTES, VIOLET_RESUME_MAGIC, JMPBUF,
  expectedRawWords, verifyRawFrame, returnContext, violetResumeContext,
  verifyVioletResumeFrame};
