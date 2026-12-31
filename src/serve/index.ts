// ns2jb protocol 2 as we speak it: greeting, request framing, datagram-B ROP
// shapes, the Cut-1/Cut-2 fragmentation planner, and the execute_request /
// ArenaMemory semantic oracle.
export * from "./bytes.ts";
export * from "./constants.ts";
export * from "./request.ts";
export * from "./greeting.ts";
export type { BuiltChain } from "./rop.ts";
export {
  buildCombinedDatagram,
  buildRequestRop,
  buildResendB,
  buildSelftestDatagram,
  buildShutdownB,
  resumeContextBytes,
  SELFTEST_FN_RET_OFFSET,
} from "./rop.ts";
export * from "./fragments.ts";
export {
  buildActivateB,
  buildActivateDatagram,
  buildBarrierB,
  buildBarrierDatagram,
  buildExecutorB,
  buildExecutorDatagram,
  buildLoaderB,
  buildLoaderDatagram,
  buildPullB,
  buildPullDatagram,
} from "./b-shapes.ts";
export type { BuildActivateBOptions, BuildExecutorBOptions } from "./b-shapes.ts";
export { planRequest, planRequestSteps } from "./plan.ts";
export type { PlanOptions, PlanStep, StepKind, TargetRegion } from "./plan.ts";
export { ArenaMemory, crc32FixtureBytes, executeRequest } from "./oracle.ts";
export type { ArenaMemoryOptions, ExecuteRequestOptions, MemoryRegion } from "./oracle.ts";
export { crc32 } from "./crc32.ts";
