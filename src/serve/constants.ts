// Protocol-2 wire/arena constants: arena-layout offsets within P, framing,
// fragmentation magics and caps — not gadget addresses, which come from
// `@sv-chain/violet`. Gated byte-for-byte against the Python stack's own
// values by `test/serve/constants.test.ts`.

// --- Engine protocol-2 wire constants (native.cjs / connection.cjs) --------
export const GREETING_BYTES = 128;
export const GREETING_WORDS = 16;
export const GREETING_MAGIC = 0x31545344; // "DST1"
export const PROTOCOL = 2;
export const PLATFORM = 2;
export const GREETING_SDK_CRC32 = 4191017850; // crc32(0, sdk, 0x5d6000)
export const GREETING_SDK_TEXT_SIZE = 0x5d6000;
export const GREETING_MEMCPY_GOT_OFFSET_FROM_MAIN = 0x46c9a00;
export const GREETING_GOT_OFFSET_FROM_MAIN = 0x46c9a10;
export const GREETING_MEMMOVE_OFFSET_FROM_SDK = 0x581f18;

export const REQUEST_MAGIC = 0x32504352; // "RCP2"
export const REQUEST_HEADER_BYTES = 0x20;
export const DATA_OFFSET = 0x20;
export const CALL_BYTES = 40;
export const MAX_CALLS = 2048;
export const MAX_DATA_BYTES = 0x20000;
export const OUTPUT_BYTES = 0x20000;
export const RESULT_BYTES = MAX_CALLS * 8;
export const READ_PIPELINE = 8; // engine streamReadVerified pipeline depth

// --- Arena map: P = malloc(0x100000) ---------------------------------------
export const ARENA_SIZE = 0x100000;
export const SCRATCH_BYTES = 0x80000; // engine scratch = P .. P+0x80000

export const OUTPUT_OFFSET = 0x4300; // engine this.output = P+0x4300
export const REQUEST_OFFSET = 0x40000; // engine scratch+REQUEST_OFFSET
export const INPUT_OFFSET = REQUEST_OFFSET + DATA_OFFSET; // P+0x40020 = this.input
export const REQUEST_RECV_LEN = 0x34048; // max request packet 0x34020 + margin
export const REQUEST_WORST_END_OFF = 0x74020; // 0x20 + align8(0x20000) + 2048*40
export const OUTPUT_WORST_END_OFF = 0x28308; // 0x4300 + 0x20000 + 2048*8 + 8 (stp tail)

// ONE datagram per request = A_PAD(0x200) || B.
export const A_REGION_BYTES = 0x200;
export const STAGING_OFF = 0xc0000 - A_REGION_BYTES; // 0xbfe00
export const B_REGION_OFF = 0xc0000;
export const B_MAX_END_OFF = 0xf0000;
export const B_REGION_BYTES = B_MAX_END_OFF - B_REGION_OFF; // 0x30000 = 192 KiB
export const HEADROOM_BELOW_B = B_REGION_OFF - SCRATCH_BYTES; // 0x40000 = 256 KiB
export const MIN_HEADROOM_BELOW_B = 0x20000; // binding invariant: 128 KiB
export const MAX_COMBINED_BYTES = 1472; // single unfragmented UDP
export const SERVE_RECV_LEN = A_REGION_BYTES + B_REGION_BYTES; // 0x30200 staging+B max
// B-chain sizes: 26 overhead words (208 B) + 14 words (112 B) per record.
export const B_OVERHEAD_BYTES = 26 * 8; // 208
export const B_PER_RECORD_BYTES = 14 * 8; // 112
// Violet resident-VM return context: the 0xb0-byte jmp_buf staged
// per request by one extra loader-B datagram.
export const RESUME_CTX_OFF = 0xeff00;
export const RESUME_CTX_BYTES = 0xb0;
export const RESUME_CHUNK_SEQ = 0xffff; // reserved chunk seq above body chunks
export const VIOLET_RESUME_MAGIC = 0x56524331; // greeting word 11 ('VRC1')
export const RESIDENT_DONE_VALUE = 0x52564d44;
export const RESIDENT_ERROR_VALUE = 0x52564d45;
export const B_REGION_EFFECTIVE_BYTES = RESUME_CTX_OFF - B_REGION_OFF; // 0x2ff00 = 196352
export const MAX_REQUEST_CALLS_FOR_B = Math.floor(
  (B_REGION_EFFECTIVE_BYTES - B_OVERHEAD_BYTES) / B_PER_RECORD_BYTES,
); // 1751

// --- Milestone B workspaces (Cut 1 + Cut 2 reservation) -------------------
export const BIG_B_OFF = 0x80000;
export const BIG_B_END_OFF = 0xb8000;
export const BIG_B_BYTES = BIG_B_END_OFF - BIG_B_OFF; // 0x38000 = 224 KiB
export const FRAG_HEADROOM_BELOW_B = B_REGION_OFF - BIG_B_END_OFF; // 0x8000 = 32 KiB
export const ENVELOPE_OFF = 0xc8000;
export const ENVELOPE_HEADER_BYTES = 16;
export const FRAG_HEADER_BYTES = ENVELOPE_HEADER_BYTES; // alias
export const FRAG_PAYLOAD_MAX = 1400;
export const ENVELOPE_BYTES = ENVELOPE_HEADER_BYTES + FRAG_PAYLOAD_MAX; // 1416
export const ENVELOPE_END_OFF = ENVELOPE_OFF + ENVELOPE_BYTES; // 0xc8588
// 16-byte outbound envelope header layout (little-endian u64 words):
//   word0 = (FRAG_MAGIC << 32) | nonce        (low 32 nonce, high 32 magic)
//   word1 = (total << 32) | index             (low 32 index, high 32 total)
export const FRAG_MAGIC = 0x32524746; // LE bytes "FGR2"
export const FRAG_INBOUND_A_MAX = A_REGION_BYTES; // 512 B from A_PAD
export const FRAG_INBOUND_B_MAX = 512; // 512 B loader trailing
export const FRAG_INBOUND_CHUNK_BYTES = FRAG_INBOUND_A_MAX + FRAG_INBOUND_B_MAX; // 1024
export const FRAG_ACK_BYTES = 8;
export const FRAG_CHUNK_SEQ_BASE = 0;
// Chunk-sequence ranges (all carried as frag_ack_tag(nonce, seq) low u32):
//   0x0000..0x7FFF  tiny-B request-body chunks
//   0x8000..0xBFFF  big-B executor chunk loaders (Cut 2)
//   0xC000..0xFEFF  non-final big-B executor pass acks
//   0xFFFF          resident-VM RESUME context loader (RESUME_CHUNK_SEQ)
export const FRAG_CHUNK_SEQ_END = 0x7fff;
export const BIG_B_CHUNK_SEQ_BASE = 0x8000;
export const BIG_B_CHUNK_SEQ_END = 0xbfff;
export const EXEC_PASS_ACK_SEQ_BASE = 0xc000;
export const EXEC_PASS_ACK_SEQ_END = 0xfeff;
export const DEFAULT_FRAG_NONCE = 0x424d0001;
// PC-side loader pipelining window (transport-only; W=1 reproduces stop-and-wait).
export const DEFAULT_LOADER_WINDOW = 4;
// Milestone B chain sizes (words; all tiny, one combined datagram).
export const LOADER_CHAIN_WORDS = 54; // 432 B + up to 512 trailing
export const LOADER_CHAIN_BYTES = LOADER_CHAIN_WORDS * 8;
export const LOADER_PAYLOAD_OFF = LOADER_CHAIN_BYTES; // relative to B_REGION_OFF
export const EXECUTOR_HEADER_WORDS = 10; // entry+header+envaddr+continuation
export const EXECUTOR_OVERHEAD_WORDS = 46; // entry+header+envcopy+sendto
export const EXECUTOR_RECORD_WORDS = 14;
export const EXECUTOR_MAX_CUT1_CALLS = 5; // 512 + (46+14*5)*8 = 1472
export const PULL_CHAIN_WORDS = 42; // 336 B
export const BARRIER_CHAIN_WORDS = 26; // 208 B
// True Cut-2 executor capacity: (0x38000/8 - 46) // 14 = 2044 records.
export const BIG_B_MAX_CALLS = Math.floor(
  (BIG_B_BYTES / 8 - EXECUTOR_OVERHEAD_WORDS) / EXECUTOR_RECORD_WORDS,
);

function assertInvariant(ok: boolean, what: string): void {
  if (!ok) throw new Error(`serve module invariant failed: ${what}`);
}
assertInvariant(EXECUTOR_MAX_CUT1_CALLS <= BIG_B_MAX_CALLS, "EXECUTOR_MAX_CUT1_CALLS <= BIG_B_MAX_CALLS");
assertInvariant(MAX_REQUEST_CALLS_FOR_B <= BIG_B_MAX_CALLS, "MAX_REQUEST_CALLS_FOR_B <= BIG_B_MAX_CALLS");
assertInvariant(
  (EXECUTOR_OVERHEAD_WORDS + EXECUTOR_RECORD_WORDS * BIG_B_MAX_CALLS) * 8 <= BIG_B_BYTES,
  "BIG_B_MAX_CALLS fits BIG_B_BYTES",
);
assertInvariant(EXEC_PASS_ACK_SEQ_BASE > BIG_B_CHUNK_SEQ_END, "EXEC_PASS_ACK_SEQ_BASE > BIG_B_CHUNK_SEQ_END");
assertInvariant(EXEC_PASS_ACK_SEQ_END < RESUME_CHUNK_SEQ, "EXEC_PASS_ACK_SEQ_END < RESUME_CHUNK_SEQ");

// --- Resident region layout (review-fix reorder) ---------------------------
export const RESIDENT_BASE_OFF = 0xf0000;
export const RESIDENT_FRAME_HEADROOM = 0x8000; // 32 KiB directly beneath WAIT

export const IMAGE_BASE_OFF = 0xf8000; // PC-poked resident image start (CRC base)
export const WAIT_CHAIN_OFF = 0xf8000; // 38 words = 0x130 B (lowest chain)
export const WAIT_CHAIN_WORDS = 38;
export const SETUP_CHAIN_OFF = 0xf8200; // 50 words = 0x190 B (runs once)
export const SETUP_CHAIN_WORDS = 50;
export const RESTORE_CHAIN_OFF = 0xf8400; // 26 words = 0xd0 B (each iteration)
export const RESTORE_CHAIN_WORDS = 26;
export const WAIT_TEMPLATE_OFF = 0xf8600; // pristine copy of WAIT chain (0x130 B)
export const JMPBUF_BYTES = 0xb0;
export const JENTRY_OFF = 0xf8800; // pthread_create arg -> SETUP chain
export const JWAIT_OFF = 0xf88b0; // B/SETUP longjmp target -> RESTORE chain
export const JWAIT_CHAIN_OFF = 0xf8960; // RESTORE longjmp target -> WAIT chain
export const JB_OFF = 0xf8a10; // WAIT longjmp target -> B_REGION entry
export const FD_SLOT_OFF = 0xf8b00; // 8 B UDP socket fd
export const LISTEN_SA_OFF = 0xf8b10; // 16 B Bind sockaddr {0.0.0.0:loop_port}
export const PC_SA_OFF = 0xf8b20; // 16 B SendTo reply sockaddr {pc_ip:reply_port}
export const PTHREAD_T_SLOT_OFF = 0xf8b30; // 8 B pthread_t out-param
export const LPUP_OFF = 0xf8b38; // 4 B startup marker b"LPUP"
export const LPUP_BYTES = 4;
export const IMAGE_END_OFF = 0xf8b40;
export const IMAGE_LEN = IMAGE_END_OFF - IMAGE_BASE_OFF; // 0xb40 = 2880 B

// Explicit aliases for older/newer prose names (kept for parity with the
// Python module's __all__ surface).
export const B_REGION = B_REGION_OFF;
export const OUTPUT_OFFSET_FROM_P = OUTPUT_OFFSET;
export const REQUEST_OFFSET_FROM_P = REQUEST_OFFSET;
export const INPUT_OFFSET_FROM_P = INPUT_OFFSET;

// --- Ports -------------------------------------------------------------
export const LOOP_PORT_DEFAULT = 31500;
export const REPLY_PORT_DEFAULT = 31337;
export const LOOP_AUTO_PORT_LO = 32000;
export const LOOP_AUTO_PORT_HI = 48000; // exclusive

// --- Oracle memory-model defaults (ArenaMemory QueryMemory regions) --------
export const QUERY_SDK_TYPE = 3;
export const QUERY_SDK_PERMISSIONS = 5;
export const QUERY_SDK_ATTRIBUTES = 0;
export const QUERY_ARENA_SIZE_LIVE = 0x1af000;

export const MAX_RESPONSE_BYTES = OUTPUT_BYTES + MAX_CALLS * 8; // 0x24000
