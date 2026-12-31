// 16-byte outbound envelope header + fragmentation helpers.
import { checkU32, packWordsLE, readU64LEBig, viewOf } from "./bytes.ts";
import {
  EXEC_PASS_ACK_SEQ_BASE,
  EXEC_PASS_ACK_SEQ_END,
  FRAG_HEADER_BYTES,
  FRAG_MAGIC,
  FRAG_PAYLOAD_MAX,
} from "./constants.ts";

/** loader ack8 = nonce<<32 | chunk_seq. */
export function fragAckTag(nonce: number, chunkSeq: number): bigint {
  checkU32("nonce", nonce);
  checkU32("chunk_seq", chunkSeq);
  return (BigInt(nonce) << 32n) | BigInt(chunkSeq);
}

/** Number of outbound fragments for an exact protocol-2 response length L. */
export function fragTotalFrags(responseLen: number): number {
  if (!Number.isInteger(responseLen)) {
    throw new TypeError("responseLen must be an int");
  }
  if (responseLen < 0) {
    throw new RangeError(`responseLen must be >= 0, got ${responseLen}`);
  }
  if (responseLen === 0) return 0;
  return Math.ceil(responseLen / FRAG_PAYLOAD_MAX);
}

function fragHeaderWords(nonce: number, total: number, index: number): [bigint, bigint] {
  checkU32("nonce", nonce);
  checkU32("total", total);
  checkU32("index", index);
  if (total < 1) {
    throw new RangeError(`total must be >= 1, got ${total}`);
  }
  if (!(index >= 0 && index < total)) {
    throw new RangeError(`index must be 0..total-1 (total=${total}), got ${index}`);
  }
  const word0 = (BigInt(FRAG_MAGIC) << 32n) | BigInt(nonce);
  const word1 = (BigInt(total) << 32n) | BigInt(index);
  return [word0, word1];
}

export { fragHeaderWords };

/** 16-B outbound envelope header: [magic<<32|nonce, total<<32|index]. */
export function packFragmentHeader(nonce: number, total: number, index: number): Uint8Array {
  const [word0, word1] = fragHeaderWords(nonce, total, index);
  return packWordsLE([word0, word1]);
}

export interface FragmentHeader {
  readonly nonce: number;
  readonly total: number;
  readonly index: number;
}

/** -> {nonce, total, index} from the 16-B envelope header (validates magic). */
export function parseFragmentHeader(data: Uint8Array): FragmentHeader {
  if (data.length < FRAG_HEADER_BYTES) {
    throw new RangeError(`fragment envelope too short: ${data.length} B < 16`);
  }
  const view = viewOf(data);
  const word0 = readU64LEBig(view, 0);
  const word1 = readU64LEBig(view, 8);
  const magic = Number(word0 >> 32n);
  const nonce = Number(word0 & 0xffffffffn);
  const total = Number(word1 >> 32n);
  const index = Number(word1 & 0xffffffffn);
  if (magic !== FRAG_MAGIC) {
    throw new RangeError(`bad FRAG_MAGIC 0x${magic.toString(16)} (want 0x${FRAG_MAGIC.toString(16)})`);
  }
  if (total < 1) {
    throw new RangeError("fragment envelope total must be >= 1");
  }
  if (index >= total) {
    throw new RangeError(`fragment index ${index} >= total ${total}`);
  }
  return { nonce, total, index };
}

export interface FragmentEnvelope extends FragmentHeader {
  readonly payload: Uint8Array;
}

/** -> {nonce, total, index, payload}; payload must be <= 1400 B. */
export function parseFragmentEnvelope(data: Uint8Array): FragmentEnvelope {
  const header = parseFragmentHeader(data);
  const payload = data.slice(FRAG_HEADER_BYTES);
  if (payload.length > FRAG_PAYLOAD_MAX) {
    throw new RangeError(`fragment payload ${payload.length} B > ${FRAG_PAYLOAD_MAX} B`);
  }
  return { ...header, payload };
}

/** 8-B completion ack for a non-final big-B executor pass. */
export function execPassAckTag(nonce: number, passIndex: number): bigint {
  checkU32("nonce", nonce);
  checkU32("pass_index", passIndex);
  const seq = EXEC_PASS_ACK_SEQ_BASE + passIndex;
  if (seq > EXEC_PASS_ACK_SEQ_END) {
    throw new RangeError(
      `executor pass index ${passIndex} exceeds the reserved ack-seq range ` +
        `0x${EXEC_PASS_ACK_SEQ_BASE.toString(16)}..0x${EXEC_PASS_ACK_SEQ_END.toString(16)}`,
    );
  }
  return fragAckTag(nonce, seq);
}
