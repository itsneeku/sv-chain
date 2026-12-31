// Violet 4.0.0 (firmware 23.0.1) addresses, as offsets from each module base.
//
// GENERATED, not hand-edited. The generator and its input constants live
// outside this repository, with the Python stack they were dumped from.
//
// Values come from the live-proven Python builders. Nothing in the test suite
// checks them against main.elf any more: that check needed the game images,
// which are not in the repository and never will be. `GADGET_BYTES` below is
// what is left of it — the instruction bytes each gadget should have, so a
// value can be checked against the image by hand.
//
// RULE: verify any new address statically (Ghidra, or the decompressed image
// whose sdk text CRC-32 is 0xf9cddb7a) BEFORE it is used on hardware.

// Gadgets in `main`. Names and semantics come from `ack_chain.G`; those the
// Python named after their own address are aliased by the generator.
// `GADGET_BYTES` below carries the instruction bytes, so a value here can be
// checked against the image instead of trusted.
export const MAIN_G_ADD_X1_SP12 = 0x2b4c90;
export const MAIN_G_ADD_X21_X20_TO_X0 = 0x118a68;
export const MAIN_G_BLR_X8 = 0x147450;
export const MAIN_G_BR_X6 = 0x2011b0;
export const MAIN_G_CALL_X8_ZERO_X3 = 0x583a0c;
export const MAIN_G_ENTRY = 0x396c40;
export const MAIN_G_GOT_LOAD_X19_A8 = 0x2b304c;
export const MAIN_G_LDP_X0_X1 = 0x28e458;
export const MAIN_G_LDP_X30_X19_SP10 = 0x2b3054;
export const MAIN_G_LDR_X0_W1_SP = 0xe0e14;
export const MAIN_G_LDR_X0_X0_10 = 0x199280;
export const MAIN_G_LDR_X0_X0_108 = 0x211b15c;
export const MAIN_G_LDR_X0_X0_18 = 0x204fc60;
export const MAIN_G_LDR_X0_X0_30 = 0x6c2514;
export const MAIN_G_LDR_X0_X19_38 = 0x25348c;
export const MAIN_G_LDR_X0_X8 = 0x1232f8;
export const MAIN_G_LDR_X1_X8_8 = 0xb93150;
export const MAIN_G_LDR_X8_SP8 = 0x69699c;
export const MAIN_G_LDR_X8_X0_30 = 0x2b4104;
export const MAIN_G_MOV_X1_X19 = 0xb6a340;
export const MAIN_G_MOV_X3_X0 = 0x3efbf8;
export const MAIN_G_RET = 0x160;
export const MAIN_G_SET_X0 = 0x6ca910;
export const MAIN_G_SET_X1_FROM_STACK = 0x6c24e8;
export const MAIN_G_SET_X2 = 0x396c40;
export const MAIN_G_SIDEEFFECT_X8 = 0x1f5804;
export const MAIN_G_SKIP_CHUNK = 0x268cfac;
export const MAIN_G_STORE_X0_X19 = 0x1751f0;
export const MAIN_G_STORE_X1_X19 = 0x3c04b4;
export const MAIN_G_STORE_X8_X19_10 = 0x22248;
export const MAIN_G_STP_X0_X1 = 0x235e60;
export const MAIN_G_SUB_X8_X19 = 0x2d6e4;
export const MAIN_G_ZERO_X4_X5 = 0xc063ec;

// Return sites the port-2 leak reads saved `x30` from. Four independent sites
// agreeing on one page-aligned base is what confirms the leak.
export const MAIN_BROADCAST_RETURN = 0x1954ab8;
export const MAIN_LOOPBACK_HP = 0xe45fe8;
export const MAIN_LOOPBACK_WS = 0x18d5b60;
export const MAIN_UNICAST_RETURN = 0x1954ae0;

// Sanity bounds on a leaked base: anything outside this range is not a base.
export const MAIN_BASE_MAX = 0x800000000000;
export const MAIN_BASE_MIN = 0x600000000000;

// Function bodies and PLT stubs in `main`. Prefer BODIES: an unresolved PLT stub
// goes to the lazy linker and silently does nothing (the `toupper` lesson).
export const MAIN_CONNECT_PLT = 0x343ca40;
export const MAIN_LONGJMP_PLT = 0x343d620;
export const MAIN_MALLOC_BODY = 0x2b7d830;
export const MAIN_MEMCPY_PLT = 0x343c210;
export const MAIN_RESUME_VA = 0x6f0070;
export const MAIN_SEND_PLT = 0x343cb50;
export const MAIN_SOCKET_PLT = 0x343ca60;

// Function bodies in `sdk`.
export const SDK_BIND_VA = 0x3bd420;
export const SDK_BIND_WRAPPER_VA = 0x3b6cc0;
export const SDK_CLOSE_VA = 0x3c08e0;
export const SDK_CORE_MASK_VA = 0x3774b0;
export const SDK_CRC32_VA = 0x3e18b0;
export const SDK_LONGJMP_BODY_VA = 0x5ae034;
export const SDK_MEMCPY = 0x581bd0;
export const SDK_MEMCPY_VA = 0x581bd0;
export const SDK_MEMMOVE_VA = 0x581f18;
export const SDK_MULTIPOP_VA = 0x391074;
export const SDK_NNSSL_INITIALIZE = 0x3cdb30;
export const SDK_POLL_VA = 0x3bff10;
export const SDK_POLL_WRAPPER_VA = 0x3b6da0;
export const SDK_PTHREAD_CREATE_VA = 0x40f580;
export const SDK_PTHREAD_EXIT_VA = 0x40f840;
export const SDK_QUERY_MEMORY_VA = 0x3cd7f0;
export const SDK_RECVFROM_VA = 0x3bb710;
export const SDK_RECVFROM_WRAPPER_VA = 0x3b6c80;
export const SDK_RECV_VA = 0x3bb3b0;
export const SDK_RECV_WRAPPER_VA = 0x3b6c70;
export const SDK_SENDTO_VA = 0x3bc6b0;
export const SDK_SEND_VA = 0x3bc510;
export const SDK_SEND_WRAPPER_VA = 0x3b6c90;
export const SDK_SET_MEMORY_ATTRIBUTE = 0x3775a0;
export const SDK_SET_MEMORY_ATTRIBUTE_IMPL = 0x37f8f0;
export const SDK_SET_MEMORY_PERMISSION = 0x377590;
export const SDK_SET_MEMORY_PERMISSION_IMPL = 0x37f7f0;
export const SDK_SLEEP_VA = 0x37fb78;
export const SDK_SLEEP_WRAPPER_VA = 0x3773d0;
export const SDK_SVC2_WRAPPER = 0x3cd7d0;
export const SDK_SVC3_WRAPPER = 0x3cd7d8;

// Identity of the sdk image itself: the version gate checks these live.
export const SDK_CRC32_EXPECTED = 0xf9cddb7a;
export const SDK_MEMCPY_GOT_VALUE_OFFSET = 0x581bd0;
export const SDK_MEMMOVE_GOT_VALUE_OFFSET = 0x581f18;
export const SDK_TEXT_SIZE = 0x5d6000;

// Ghidra-verified instruction bytes for each catalogue gadget, keyed by offset.
// Check these against the image rather than trusting the number above.
export const GADGET_BYTES: Readonly<Record<number, string>> = Object.freeze({
  0x22248: "680a00f9f30b40f9fd7bc2a8c0035fd6",
  // sub x8,x8,x19; str x8,[x20,#0x18]; ldp x20,x19,[sp,#0x10]; ldp x29,x30,[sp],#0x20; ret
  0x2d6e4: "080113cb880e00f9f44f41a9fd7bc2a8c0035fd6",
  // ldr x0,[sp]; ldr w1,[sp,#8]; ldp x29,x30,[sp,#0x10]; add sp,sp,#0x20; ret
  0xe0e14: "e00340f9e10b40b9fd7b41a9ff830091c0035fd6",
  // mov x3,x8; mov x0,x3; ret
  0xf81f8: "e30308aae00303aac0035fd6",
  0x118a68: "b502148bf44f41a9e00315aafe57c2a8c0035fd6",
  // ldr x0,[x8]; ldr x30,[sp],#0x10; ret
  0x1232f8: "000140f9fe0741f8c0035fd6",
  // blr x8; ldr x30,[sp],#0x10; ret
  0x147450: "00013fd6fe0741f8c0035fd6",
  // str x0,[x19]; ldp x30,x19,[sp],#0x10; ret
  0x1751f0: "600200f9fe4fc1a8c0035fd6",
  0x199280: "000840f9fe0741f8",
  // ldr x8,[sp,#8]; side-effect store x8 to main+0x46ef2a0; ldr x30,[sp],#0x10; ret
  0x1f5804: "e80740f9c92702d0285101f9fe0741f8c0035fd6",
  // ldp x30,x19,[sp],#0x10; br x6
  0x2011b0: "fe4fc1a8c0001fd6",
  // stp x0,x1,[x19]; ldp x30,x19,[sp],#0x10; ret
  0x235e60: "600600a9fe4fc1a8c0035fd6",
  // ldr x0,[x19,#0x38]; ldp x30,x19,[sp],#0x10; ret
  0x25348c: "601e40f9fe4fc1a8c0035fd6",
  // ldp x0,x1,[sp]; ldp x30,x19,[sp,#0x10]; add sp,sp,#0x20; ret
  0x28e458: "e00740a9fe4f41a9ff830091c0035fd6",
  0x2b304c: "685640f900b182b9fe4fc1a8c0035fd6",
  0x2b3054: "fe4fc1a8c0035fd6",
  // ldr x8,[x0,#0x30]; mov x0,x8; ldr x30,[sp],#0x10; ret
  0x2b4104: "081840f9e00308aafe0741f8c0035fd6",
  // add x1,sp,#0xc; ldr w0,[x1]; ldr x30,[sp],#0x10; ret
  0x2b4c90: "e1330091200040b9fe0741f8c0035fd6",
  // ldr x0,[x0,#0x48]; ret
  0x383b40: "002440f9c0035fd6",
  // ldr x2,[sp,#8]; ldp x20,x19,[sp,#0x10]; mov x0,x2; ldr x30,[sp],#0x20; ret
  0x396c40: "e20740f9f44f41a9e00302aafe0742f8c0035fd6",
  // str x1,[x19]; ldp x30,x19,[sp],#0x10; ret
  0x3c04b4: "610200f9fe4fc1a8c0035fd6",
  // mov x3,x0; stp x3,x19,[x20,#0x38]; ldr w8,[x1,#0x68]; sub w8,w8,#1; str w8,[x20,#0x48]; ldp x20,x19,[sp,#0x10]; ldr x30,[sp],#0x20; ret
  0x3efbf8: "e30300aa83ce03a9286840b908050051884a00b9f44f41a9fe0742f8c0035fd6",
  // ldr x2,[x8]; mov x0,x2; ret
  0x421c38: "020140f9e00302aac0035fd6",
  // mov x3,xzr; blr x8; ldr x30,[sp],#0x10; ret
  0x583a0c: "e3031faa00013fd6fe0741f8c0035fd6",
  // ldr x8,[sp,#8]; rev x0,x8; ldr x30,[sp],#0x10; ret
  0x69699c: "e80740f9000dc0dafe0741f8c0035fd6",
  0x6c24e8: "e10740f93f0008ebe0179f1afe0741f8c0035fd6",
  // ldr x0,[x0,#0x30]; ldr x30,[sp],#0x10; ret
  0x6c2514: "001840f9fe0741f8c0035fd6",
  // ldr x0,[sp,#8]; ldr x30,[sp],#0x10; ret
  0x6ca910: "e00740f9fe0741f8c0035fd6",
  // ldr x0,[x0,#0x50]; ret
  0x6ec50c: "002840f9c0035fd6",
  // x1=x19; ldp x20,x19,[sp,#0x10]; ldp x29,x30,[sp],#0x20; ret
  0xb6a340: "e10313aaf44f41a9fd7bc2a8c0035fd6",
  // ldr x1,[x8,#8]; ldp x29,x30,[sp],#0x10; ret
  0xb93150: "010540f9fd7bc1a8c0035fd6",
  // mov x4,x0; mov x5,x1; ldp x29,x30,[sp],#0x10; mov x0,x4; mov x1,x5; ret
  0xc063ec: "e40300aae50301aafd7bc1a8e00304aae10305aac0035fd6",
  // blr x1; ldp x29,x30,[sp],#0x10; ret
  0xda2fd8: "20003fd6fd7bc1a8c0035fd6",
  0x204fc60: "000c40f9f30b40f9fd7bc2a8c0035fd6",
  0x211b15c: "008440f9f44f42a9f65741a9fd7bc3a8c0035fd6",
  0x268cfac: "fd7b4da9ff830391c0035fd6",
});

// Saved-x30 return sites the port-2 leak discloses, with the Python's own
// description of each. A page-aligned base that two of them agree on is a
// confirmed base.
export const LEAK_RETURN_SITES: ReadonlyArray<{ readonly offset: number; readonly label: string }> = Object.freeze([
  { offset: 0xd5dc00, label: "caller-of-poller saved x30 (i=31)" },
  { offset: 0xd5e180, label: "poller caller saved x30 (i=23)" },
  { offset: 0x1954ab8, label: "dispatcher saved x30, 0x7C poller branch (i=11)" },
  { offset: 0x1954ae0, label: "dispatcher saved x30, 0x80 poller branch (i=11)" },
]);
