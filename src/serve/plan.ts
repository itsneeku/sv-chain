// PC-side datagram plan for one protocol-2 request (Cut 1 + Cut 2).
import { align8, checkLenRange, checkU32, concatBytes, type Word } from "./bytes.ts";
import {
  A_REGION_BYTES,
  BIG_B_CHUNK_SEQ_BASE,
  BIG_B_CHUNK_SEQ_END,
  BIG_B_MAX_CALLS,
  BIG_B_OFF,
  DEFAULT_FRAG_NONCE,
  EXECUTOR_MAX_CUT1_CALLS,
  FRAG_ACK_BYTES,
  FRAG_CHUNK_SEQ_BASE,
  FRAG_CHUNK_SEQ_END,
  FRAG_HEADER_BYTES,
  FRAG_INBOUND_A_MAX,
  FRAG_INBOUND_CHUNK_BYTES,
  FRAG_PAYLOAD_MAX,
  MAX_COMBINED_BYTES,
  OUTPUT_BYTES,
  OUTPUT_OFFSET,
  REQUEST_OFFSET,
  RESUME_CHUNK_SEQ,
  RESUME_CTX_OFF,
} from "./constants.ts";
import { buildActivateB, buildExecutorB, buildExecutorDatagram, buildLoaderDatagram, buildPullDatagram } from "./b-shapes.ts";
import { padAPad } from "./chain-helpers.ts";
import { fragAckTag, fragTotalFrags, execPassAckTag } from "./fragments.ts";
import { SDK_LONGJMP_BODY_VA } from "../violet/index.ts";
import { expectedResponseLen, parseRequest, type CallRecord, type Request } from "./request.ts";
import { buildCombinedDatagram, resumeContextBytes } from "./rop.ts";

export type StepKind = "combined" | "loader" | "resume_loader" | "executor" | "activate" | "pull";
export type TargetRegion = "tinyb" | "bigb";

export interface PlanStep {
  readonly kind: StepKind;
  readonly framed: boolean;
  readonly datagram: Uint8Array;
  readonly expectedLen: number;
  readonly label: string;
  readonly retries: number;
  readonly delayBefore: number;
  readonly targetRegion: TargetRegion;
  readonly resumeBytes: Uint8Array | null;
  readonly execPassIndex: number;
  readonly execPassTotal: number;
  readonly finalFrag0: boolean;
  residentVm?: boolean;
  loaderWindowGroup?: number;
  readonly resumeContext?: boolean;
  /** Kind-specific metadata (target/offset/chunkSeq/ackTag/nonce/total/...). */
  readonly extra: Readonly<Record<string, unknown>>;
}

interface SeamOptions {
  readonly expectedLen: number;
  readonly label: string;
  readonly retries: number;
  readonly targetRegion: TargetRegion;
  readonly passIndex?: number | undefined;
  readonly passTotal?: number | undefined;
  readonly finalFrag0?: boolean;
  readonly resumeBytes?: Uint8Array;
}

interface StepBase {
  readonly kind: StepKind;
  readonly framed: boolean;
  readonly datagram: Uint8Array;
  readonly extra: Readonly<Record<string, unknown>>;
  readonly resumeContext?: boolean;
}

function withSeam(base: StepBase, seam: SeamOptions): PlanStep {
  const step: PlanStep = {
    kind: base.kind,
    framed: base.framed,
    datagram: base.datagram,
    extra: base.extra,
    expectedLen: seam.expectedLen,
    label: seam.label,
    retries: seam.retries,
    delayBefore: 0,
    targetRegion: seam.targetRegion,
    resumeBytes: seam.resumeBytes ?? null,
    execPassIndex: seam.passIndex ?? 0,
    execPassTotal: seam.passTotal ?? 1,
    finalFrag0: seam.finalFrag0 ?? false,
  };
  if (base.resumeContext !== undefined) (step as { resumeContext?: boolean }).resumeContext = base.resumeContext;
  return step;
}

/**
 * Tag contiguous plain loader steps with a loader-window group id.
 *
 * Additive metadata only (no wire change): the shim may pipeline only the
 * plain idempotent loader-B steps inside one group. Resume loaders, executors,
 * activates and pulls always break the group and stay W=1.
 */
function annotateLoaderWindows(steps: PlanStep[]): PlanStep[] {
  let groupId = 0;
  let current: number | null = null;
  for (const step of steps) {
    const plainLoader = step.kind === "loader" && !step.resumeContext;
    if (plainLoader) {
      if (current === null) {
        current = groupId;
        groupId++;
      }
      step.loaderWindowGroup = current;
    } else {
      current = null;
    }
  }
  return steps;
}

/** Request-body chunk loaders (tiny-B range 0..0x7FFF), offset >= 0x200. */
function planBodyLoaderSteps(P: number, main: number, sdk: number, raw: Uint8Array, nonce: number, total: number, passTotal: number): PlanStep[] {
  const steps: PlanStep[] = [];
  if (raw.length <= A_REGION_BYTES) return steps;
  let chunkSeq = FRAG_CHUNK_SEQ_BASE;
  for (let off = A_REGION_BYTES; off < raw.length; off += FRAG_INBOUND_CHUNK_BYTES) {
    if (chunkSeq > FRAG_CHUNK_SEQ_END) {
      throw new RangeError(`request-body chunk seq ${chunkSeq} exceeds tiny-B range 0x${FRAG_CHUNK_SEQ_BASE.toString(16)}..0x${FRAG_CHUNK_SEQ_END.toString(16)}`);
    }
    const chunk = raw.slice(off, off + FRAG_INBOUND_CHUNK_BYTES);
    const target = P + REQUEST_OFFSET + off;
    const ackTag = fragAckTag(nonce, chunkSeq);
    const datagram = buildLoaderDatagram(P, main, sdk, target, chunk, ackTag);
    const aLen = Math.min(chunk.length, FRAG_INBOUND_A_MAX);
    const bLen = chunk.length - aLen;
    steps.push(
      withSeam(
        {
          kind: "loader",
          framed: false,
          datagram,
          extra: { target, offset: off, chunkSeq, ackTag, aLen, bLen, length: chunk.length, nonce, total },
        },
        { expectedLen: FRAG_ACK_BYTES, label: `loader:tinyb:seq=${chunkSeq}`, retries: 2, targetRegion: "tinyb", passIndex: 0, passTotal },
      ),
    );
    chunkSeq++;
  }
  return steps;
}

/** Outbound pull-B[i] steps for fragments 1..total-1 following the final pass. */
function planPullSteps(P: number, main: number, sdk: number, nonce: number, total: number, respLen: number, passIndex?: number, passTotal?: number): PlanStep[] {
  const steps: PlanStep[] = [];
  for (let fragIndex = 1; fragIndex < total; fragIndex++) {
    const outOff = fragIndex * FRAG_PAYLOAD_MAX;
    const flen = Math.min(FRAG_PAYLOAD_MAX, respLen - outOff);
    const datagram = buildPullDatagram(P, main, sdk, nonce, total, fragIndex, outOff, flen);
    steps.push(
      withSeam(
        { kind: "pull", framed: true, datagram, extra: { fragIndex, outOff, flen, nonce, total, expectedDgramLen: FRAG_HEADER_BYTES + flen } },
        { expectedLen: FRAG_HEADER_BYTES + flen, label: `pull:${fragIndex}`, retries: 2, targetRegion: "tinyb", passIndex, passTotal },
      ),
    );
  }
  return steps;
}

function planBigBSteps(
  P: number,
  main: number,
  sdk: number,
  raw: Uint8Array,
  req: Request,
  out: number,
  nonce: number,
  respLen: number,
  frag0Len: number,
  total: number,
  longjmpIndices: readonly number[],
): PlanStep[] {
  const residentVm = longjmpIndices.length === 1;
  const vmK = residentVm ? longjmpIndices[0]! : null;
  const count = req.count;
  const passRanges: Array<[start: number, nrec: number]> = [];
  for (let start = 0; start < count; ) {
    const nrec = Math.min(BIG_B_MAX_CALLS, count - start);
    passRanges.push([start, nrec]);
    start += nrec;
  }
  const passTotal = passRanges.length;

  const steps: PlanStep[] = [];
  steps.push(...planBodyLoaderSteps(P, main, sdk, raw, nonce, total, passTotal));

  let bigSeq = BIG_B_CHUNK_SEQ_BASE;
  let vmPass: number | null = null;
  for (let passIndex = 0; passIndex < passRanges.length; passIndex++) {
    const [start, nrec] = passRanges[passIndex]!;
    const isLast = passIndex === passTotal - 1;
    const passRecords = req.records.slice(start, start + nrec);
    const passAck: Word | undefined = isLast ? undefined : execPassAckTag(nonce, passIndex);
    const chain = buildExecutorB(P, main, sdk, passRecords, out, nonce, isLast ? frag0Len : null, {
      totalCount: count,
      resultIndexBase: start,
      sendFrag0: isLast,
      ackTag: passAck,
      chainBaseOff: BIG_B_OFF,
      passIndex,
      passTotal,
    });
    const chainBytes = chain.bytes;

    // 2) Chunk-load this pass's executor chain into big-B.
    for (let off = 0; off < chainBytes.length; off += FRAG_INBOUND_CHUNK_BYTES) {
      if (bigSeq > BIG_B_CHUNK_SEQ_END) {
        throw new RangeError(`big-B chunk seq ${bigSeq} exceeds big-B range 0x${BIG_B_CHUNK_SEQ_BASE.toString(16)}..0x${BIG_B_CHUNK_SEQ_END.toString(16)}`);
      }
      const chunk = chainBytes.slice(off, off + FRAG_INBOUND_CHUNK_BYTES);
      const target = P + BIG_B_OFF + off;
      const ackTag = fragAckTag(nonce, bigSeq);
      const datagram = buildLoaderDatagram(P, main, sdk, target, chunk, ackTag);
      const aLen = Math.min(chunk.length, FRAG_INBOUND_A_MAX);
      const bLen = chunk.length - aLen;
      steps.push(
        withSeam(
          {
            kind: "loader",
            framed: false,
            datagram,
            extra: { target, offset: off, chunkSeq: bigSeq, ackTag, aLen, bLen, length: chunk.length, nonce, total, regionBase: P + BIG_B_OFF },
          },
          {
            expectedLen: FRAG_ACK_BYTES,
            label: `loader:bigb:pass${passIndex + 1}/${passTotal}:seq=${bigSeq}`,
            retries: 2,
            targetRegion: "bigb",
            passIndex,
            passTotal,
          },
        ),
      );
      bigSeq++;
    }

    // 3) RESUME loader for the pass holding the resident-VM entry record.
    if (residentVm && vmK !== null && start <= vmK && vmK < start + nrec) {
      const local = vmK - start;
      const lay = chain.layout as { chainBase: number; headerWords: number; storeGadget: number };
      const resultSlot = P + OUTPUT_OFFSET + align8(out) + 8 * vmK;
      const resumeBytes = resumeContextBytes(P, main, lay.chainBase, lay.headerWords, local, resultSlot, lay.storeGadget);
      const ackTag = fragAckTag(nonce, RESUME_CHUNK_SEQ);
      const resumeDatagram = buildLoaderDatagram(P, main, sdk, P + RESUME_CTX_OFF, resumeBytes, ackTag);
      const aLen = Math.min(resumeBytes.length, FRAG_INBOUND_A_MAX);
      const bLen = resumeBytes.length - aLen;
      steps.push(
        withSeam(
          {
            kind: "resume_loader",
            framed: false,
            datagram: resumeDatagram,
            resumeContext: true,
            extra: { target: P + RESUME_CTX_OFF, offset: RESUME_CTX_OFF, chunkSeq: RESUME_CHUNK_SEQ, ackTag, aLen, bLen, length: resumeBytes.length, nonce, total, residentVm: true },
          },
          {
            expectedLen: FRAG_ACK_BYTES,
            label: `resume_loader:pass${passIndex + 1}/${passTotal}:seq=${RESUME_CHUNK_SEQ}`,
            retries: 2,
            targetRegion: "tinyb",
            passIndex,
            passTotal,
            resumeBytes,
          },
        ),
      );
    }

    // 4) Activate-B pivots into the chunk-loaded big-B executor.
    const activate = buildActivateB(P, main, sdk, {
      passIndex,
      passTotal,
      outputBytes: out,
      chainBaseOff: BIG_B_OFF,
      headerWords: chain.layout["headerWords"] as number,
      recordStride: chain.layout["recordStride"] as number,
      storeGadget: chain.layout["storeGadget"] as number,
    });
    const aPad = raw.slice(0, A_REGION_BYTES);
    const activateDatagram = concatBytes(padAPad(aPad), activate.bytes);
    if (activateDatagram.length > MAX_COMBINED_BYTES) {
      throw new RangeError(`activate datagram ${activateDatagram.length} B > ${MAX_COMBINED_BYTES} B`);
    }
    const expected = isLast ? FRAG_HEADER_BYTES + frag0Len : FRAG_ACK_BYTES;
    steps.push(
      withSeam(
        {
          kind: "activate",
          framed: isLast,
          datagram: activateDatagram,
          extra: {
            count,
            passRecordStart: start,
            passRecordCount: nrec,
            outputBytes: out,
            responseLen: respLen,
            frag0Len,
            total,
            nonce,
            expectedDgramLen: expected,
            ackTag: passAck,
          },
        },
        {
          expectedLen: expected,
          label: `activate:pass${passIndex + 1}/${passTotal}:${isLast ? "frag0" : "ack"}`,
          retries: 0,
          targetRegion: "bigb",
          passIndex,
          passTotal,
          finalFrag0: isLast,
        },
      ),
    );

    if (residentVm && vmK !== null && start <= vmK && vmK < start + nrec) {
      vmPass = passIndex;
    }
  }

  // 5) Outbound pulls follow the final (frag0-sending) pass.
  steps.push(...planPullSteps(P, main, sdk, nonce, total, respLen, passTotal - 1, passTotal));

  const finals = steps.filter((s) => s.finalFrag0);
  if (finals.length !== 1 || finals[0]!.kind !== "activate") {
    throw new Error("internal: exactly one activate step must carry finalFrag0");
  }
  if (finals[0]!.execPassIndex !== passTotal - 1) {
    throw new Error("internal: the final frag0 pass must be the last pass");
  }
  if (residentVm && vmPass !== null) {
    for (const step of steps) {
      if (step.execPassIndex === vmPass) step.residentVm = true;
    }
  }
  return annotateLoaderWindows(steps);
}

export interface PlanOptions {
  readonly outputBytes?: number;
  readonly nonce?: number;
}

/**
 * PC-side datagram plan for one protocol-2 request (Cut 1 + Cut 2).
 *
 * Returns ordered steps:
 *   - legacy fast path (count<=5, len(request)<=0x200 and L<=1400 and legacy
 *     B fits): one combined-kind step, raw response.
 *   - Cut-1 executor path (count<=5): body loaders (if needed), optional
 *     resume loader, one executor-kind combined datagram, pulls.
 *   - Cut-2 big-B path (count>=6, up to MAX_CALLS=2048): body loaders; per
 *     pass (<= BIG_B_MAX_CALLS records, split for >2044): big-B chunk
 *     loaders, optional resume loader for the pass containing the single
 *     longjmp record, then an activate step (final_frag0 only on the last
 *     pass); outbound pulls after the final pass.
 * Stop packets (count==0) return [] (never sent to the console).
 */
export function planRequestSteps(P: number, main: number, sdk: number, requestBytes: Uint8Array, options: PlanOptions = {}): PlanStep[] {
  const raw = requestBytes;
  const req = parseRequest(raw);
  if (req.count === 0) return [];
  let out: number;
  if (options.outputBytes === undefined) {
    out = req.outputBytes;
  } else {
    out = checkLenRange("outputBytes", options.outputBytes, 0, OUTPUT_BYTES);
    if (out !== req.outputBytes) {
      throw new RangeError(`outputBytes ${out} != request header outputBytes ${req.outputBytes}`);
    }
  }
  const nonce = checkU32("nonce", options.nonce ?? DEFAULT_FRAG_NONCE);
  const respLen = expectedResponseLen(req.count, out);
  const frag0Len = Math.min(respLen, FRAG_PAYLOAD_MAX);
  const total = fragTotalFrags(respLen);

  // Resident-VM entry detection: fn == sdk+longjmp ONLY.
  const longjmpIndices: number[] = [];
  req.records.forEach((rec: CallRecord, index: number) => {
    if (rec.fn === sdk + SDK_LONGJMP_BODY_VA) longjmpIndices.push(index);
  });
  if (longjmpIndices.length > 1) {
    throw new RangeError(`request has ${longjmpIndices.length} longjmp records; at most one resident-VM entry is supported`);
  }
  const residentVm = longjmpIndices.length === 1;

  // Legacy Milestone-A single-datagram fast path: unchanged, raw response.
  if (!residentVm && req.count <= EXECUTOR_MAX_CUT1_CALLS && raw.length <= A_REGION_BYTES && respLen <= FRAG_PAYLOAD_MAX) {
    let combined: Uint8Array | null;
    try {
      combined = buildCombinedDatagram(P, main, sdk, raw);
    } catch {
      combined = null;
    }
    if (combined !== null) {
      return [
        withSeam(
          { kind: "combined", framed: false, datagram: combined, extra: { count: req.count, outputBytes: out, responseLen: respLen, frag0Len, total: 1 } },
          { expectedLen: respLen, label: "combined", retries: 0, targetRegion: "tinyb" },
        ),
      ];
    }
  }

  // Cut-2 big-B path (count > 5; split across passes > BIG_B_MAX_CALLS).
  if (req.count > EXECUTOR_MAX_CUT1_CALLS) {
    return planBigBSteps(P, main, sdk, raw, req, out, nonce, respLen, frag0Len, total, longjmpIndices);
  }

  // Cut-1 fast executor path (count<=5, one combined datagram).
  const steps: PlanStep[] = [];
  steps.push(...planBodyLoaderSteps(P, main, sdk, raw, nonce, total, 1));
  const aPad = raw.slice(0, A_REGION_BYTES);
  const execDatagram = buildExecutorDatagram(P, main, sdk, req.records, out, nonce, frag0Len, aPad);
  if (residentVm) {
    const k = longjmpIndices[0]!;
    const lay = execDatagram.layout as { chainBase: number; headerWords: number; storeGadget: number };
    const resultSlot = P + OUTPUT_OFFSET + align8(out) + 8 * k;
    const resumeBytes = resumeContextBytes(P, main, lay.chainBase, lay.headerWords, k, resultSlot, lay.storeGadget);
    const ackTag = fragAckTag(nonce, RESUME_CHUNK_SEQ);
    const resumeDatagram = buildLoaderDatagram(P, main, sdk, P + RESUME_CTX_OFF, resumeBytes, ackTag);
    const aLen = Math.min(resumeBytes.length, FRAG_INBOUND_A_MAX);
    const bLen = resumeBytes.length - aLen;
    steps.push(
      withSeam(
        {
          kind: "loader",
          framed: false,
          datagram: resumeDatagram,
          resumeContext: true,
          extra: { target: P + RESUME_CTX_OFF, offset: RESUME_CTX_OFF, chunkSeq: RESUME_CHUNK_SEQ, ackTag, aLen, bLen, length: resumeBytes.length, nonce, total, residentVm: true },
        },
        { expectedLen: FRAG_ACK_BYTES, label: `resume_loader:seq=${RESUME_CHUNK_SEQ}`, retries: 2, targetRegion: "tinyb", resumeBytes },
      ),
    );
  }
  steps.push(
    withSeam(
      {
        kind: "executor",
        framed: true,
        datagram: execDatagram.bytes,
        extra: { count: req.count, outputBytes: out, responseLen: respLen, frag0Len, total, nonce, expectedDgramLen: FRAG_HEADER_BYTES + frag0Len },
      },
      { expectedLen: FRAG_HEADER_BYTES + frag0Len, label: "executor:fast", retries: 0, targetRegion: "tinyb", finalFrag0: true },
    ),
  );
  steps.push(...planPullSteps(P, main, sdk, nonce, total, respLen));
  if (residentVm) {
    for (const step of steps) step.residentVm = true;
  }
  return annotateLoaderWindows(steps);
}

/** Return the ordered full datagrams for one request (see planRequestSteps). */
export function planRequest(P: number, main: number, sdk: number, requestBytes: Uint8Array, options: PlanOptions = {}): Uint8Array[] {
  return planRequestSteps(P, main, sdk, requestBytes, options).map((step) => step.datagram);
}
