const crypto = require('node:crypto');
const {expandLinearCalls, LINEAR_STEP: STEP, SENTINEL,
  MAIN_GADGETS} = require('./frames.cjs');

// Address order is deliberate: a shared downward-stack reserve, one live
// stackful call island, one-shot stacks, verified-stackless stacks, persistent
// metadata, then immutable templates. Native stacks can therefore grow only
// into disposable lower memory, while reusable source material stays above
// every live stack.
const PAGE = 4096;
const CONTROL_STEP = 0x100;
const TABLE_STEP = 0x80;

const align = (value, bytes = PAGE) => Math.ceil(value / bytes) * bytes;
const check = (ok, message) => { if (!ok) throw Error(message); };

function continuation(value, code) {
  const tail = value || {kind: 'exit'};
  check(tail && typeof tail === 'object' && !Array.isArray(tail),
    'VM arena continuation must be an object');
  if (tail.kind === 'exit') return {...tail, tables: 0, stackBytes: 0, nativeCalls: 0};
  if (tail.kind === 'pivot') {
    check(Number.isSafeInteger(tail.context) && tail.context > 0 &&
      tail.context % 8 === 0,
    'VM arena pivot context is invalid');
    check(code?.longjmp, 'VM arena pivot needs the longjmp helper');
    return {...tail, tables: 0, stackBytes: STEP, nativeCalls: 0};
  }
  if (tail.kind === 'pivot-memory') {
    check(Number.isSafeInteger(tail.contextAddress) &&
      tail.contextAddress > 0 && tail.contextAddress % 8 === 0 &&
      code?.load64 && code?.longjmp,
    'VM arena memory pivot is invalid');
    return {...tail, tables: 0, stackBytes: 2 * STEP, nativeCalls: 0};
  }
  if (tail.kind === 'branch-byte') {
    check(typeof tail.normalized === 'boolean' &&
      Number.isSafeInteger(tail.zeroContext) && tail.zeroContext > 0 &&
      tail.zeroContext % 8 === 0 &&
      Number.isSafeInteger(tail.nonzeroContext) && tail.nonzeroContext > 0 &&
      tail.nonzeroContext % 8 === 0 &&
      Number.isInteger(tail.selectorByte) && tail.selectorByte >= 0 &&
      tail.selectorByte <= 7 && code?.normalizeStatus &&
      code?.memcpy && code?.longjmp,
    'VM arena byte branch is invalid');
    return {...tail, tables: 0,
      stackBytes: (tail.normalized ? 3 : 4) * STEP, nativeCalls: 1};
  }
  throw Error('Unknown VM arena continuation');
}

function prepareDefinitions(definitions, sdk, code, options) {
  const stateBase = options.stateBase ?? null, stateBytes = options.stateBytes ?? 0;
  const discardCompilerResults = options.discardCompilerResults === true;
  return definitions.map(definition => {
    const expanded = expandLinearCalls(definition.calls, sdk, stateBase, stateBytes);
    if (discardCompilerResults) {
      const loads = new Set([
        ...expanded.patches.map(patch => patch.load),
        ...expanded.functionPatches.map(patch => patch.load),
      ]);
      for (const index of loads) expanded.expanded[index].discardResult = true;
    }
    const stackOffsets = [];
    let stackBytes = 0;
    for (const call of expanded.expanded) {
      stackOffsets.push(stackBytes);
      check(!call.intrinsic, 'VM fill intrinsics are not supported by the call primitive');
      stackBytes += STEP;
    }
    const tail = continuation(definition.continuation, code);
    return {...definition, ...expanded, continuation: tail,
      stackOffsets, stackBytes: stackBytes + tail.stackBytes};
  });
}

function contextOffset(base, cursor, directBytes) {
  cursor = align(cursor, CONTROL_STEP);
  if (!directBytes || directBytes > 0x10000) return cursor;
  const within = (base + cursor) & 0xffff;
  return within + directBytes <= 0x10000 ? cursor : cursor + 0x10000 - within;
}

function layoutVMArena(base, sdk, main, definitions, code, options = {}) {
  check(Number.isSafeInteger(base) && base % PAGE === 0 &&
    Number.isSafeInteger(sdk) && sdk % PAGE === 0 &&
    Number.isSafeInteger(main) && main % PAGE === 0 &&
    Array.isArray(definitions) && definitions.length > 0,
  'VM arena bases or definitions violate the generated-frame layout');
  const names = definitions.map(definition => definition?.name);
  const directNames = options.directNames || names;
  check(names.every(name => typeof name === 'string') &&
    new Set(names).size === names.length,
  'VM arena segment names must be unique');
  check(definitions.every(definition =>
    ['one-shot', 'stackless', 'island'].includes(definition.kind)),
  'VM arena segment has an unknown lifetime kind');
  check(Array.isArray(directNames) &&
    new Set(directNames).size === directNames.length &&
    directNames.every(name => names.includes(name)),
  'VM arena direct contexts must name unique segments');
  const prepared = prepareDefinitions(definitions, sdk, code, options);
  const contextOrder = [...directNames, ...names.filter(name => !directNames.includes(name))];
  const stackReserveBytes = options.stackReserveBytes ?? 0x10000;
  const runtimeBytes = options.runtimeBytes ?? PAGE;
  check(stackReserveBytes >= PAGE && stackReserveBytes % PAGE === 0 &&
    runtimeBytes >= 0 && runtimeBytes % PAGE === 0,
  'VM arena reserve sizes violate the page layout');

  let cursor = stackReserveBytes;
  const stackful = prepared.filter(segment => segment.kind === 'island');
  const islandOffset = cursor;
  const islandBytes = stackful.length ?
    align(Math.max(...stackful.map(segment => segment.stackBytes))) : 0;
  cursor += islandBytes;
  const oneShotOffset = cursor;
  for (const segment of prepared.filter(segment => segment.kind === 'one-shot')) {
    segment.stackOffset = cursor;
    cursor += segment.stackBytes;
  }
  const oneShotBytes = cursor - oneShotOffset;
  const stacklessOffset = cursor;
  for (const segment of prepared.filter(segment => segment.kind === 'stackless')) {
    segment.stackOffset = cursor;
    cursor += segment.stackBytes;
  }
  const stacklessBytes = cursor - stacklessOffset;
  for (const segment of stackful) segment.stackOffset = islandOffset;
  cursor = align(cursor);

  const controlsOffset = contextOffset(base, cursor, directNames.length * CONTROL_STEP);
  const contexts = new Map(contextOrder.map((name, index) =>
    [name, base + controlsOffset + index * CONTROL_STEP]));
  cursor = controlsOffset + contextOrder.length * CONTROL_STEP;
  const resultsOffset = align(cursor, 8);
  cursor = resultsOffset;
  for (const segment of prepared) {
    segment.resultsOffset = cursor;
    cursor += segment.expanded.length * 8;
  }
  const resultsBytes = cursor - resultsOffset;
  const tablesOffset = align(cursor, 0x100);
  cursor = tablesOffset;
  for (const segment of prepared) {
    segment.tablesOffset = cursor;
    cursor += (segment.expanded.length + segment.continuation.tables) * TABLE_STEP;
  }
  const tablesBytes = cursor - tablesOffset;
  const runtimeOffset = align(cursor);
  cursor = runtimeOffset + runtimeBytes;
  const templatesOffset = align(cursor, 0x100);
  cursor = templatesOffset;
  for (const segment of stackful) {
    segment.templateOffset = cursor;
    cursor += segment.stackBytes;
  }
  const templateBytes = cursor - templatesOffset;
  const frameBytes = align(cursor);
  const segments = Object.fromEntries(prepared.map(segment => [segment.name, {
    kind: segment.kind, context: contexts.get(segment.name),
    contextOffset: contexts.get(segment.name) - base,
    stackOffset: segment.stackOffset, stackBytes: segment.stackBytes,
    resultsOffset: segment.resultsOffset, tablesOffset: segment.tablesOffset,
    expandedCalls: segment.expanded.length,
    ...(segment.templateOffset === undefined ? {} : {templateOffset: segment.templateOffset}),
  }]));
  return {kind: 'vm-combined-arena-layout', base, bytes: frameBytes,
    stackReserveOffset: 0, stackReserveBytes, islandOffset, islandBytes,
    oneShotOffset, oneShotBytes, stacklessOffset, stacklessBytes,
    controlsOffset,
    controlsBytes: contextOrder.length * CONTROL_STEP,
    directControlsBytes: directNames.length * CONTROL_STEP,
    contextOrder, directNames: [...directNames], contexts,
    resultsOffset, resultsBytes, tablesOffset, tablesBytes,
    runtimeOffset, runtimeBytes, templatesOffset, templateBytes, segments};
}

function mergeRanges(ranges, frameBytes) {
  const sorted = ranges.map(({offset, bytes}) => {
    check(Number.isInteger(offset) && Number.isInteger(bytes) &&
      offset >= 0 && bytes > 0 && offset + bytes <= frameBytes,
    'VM arena mutation is outside its frame');
    return {offset, bytes};
  })
    .sort((left, right) => left.offset - right.offset || left.bytes - right.bytes);
  const merged = [];
  for (const range of sorted) {
    const prior = merged.at(-1);
    if (!prior || range.offset > prior.offset + prior.bytes) merged.push({...range});
    else prior.bytes = Math.max(prior.offset + prior.bytes, range.offset + range.bytes) - prior.offset;
  }
  return merged;
}

function normalizedHash(frame, ranges) {
  const copy = Buffer.from(frame);
  for (const range of ranges) copy.fill(0, range.offset, range.offset + range.bytes);
  return crypto.createHash('sha256').update(copy).digest('hex');
}

function buildVMArena(base, sdk, main, definitions, code, layout, options = {}) {
  check(layout?.kind === 'vm-combined-arena-layout' && layout.base === base &&
    Number.isSafeInteger(main) && main % PAGE === 0,
    'VM arena build does not match its computed layout');
  const prepared = prepareDefinitions(definitions, sdk, code, options);
  const frame = Buffer.alloc(layout.bytes), proofs = {}, mutations = [
    {offset: layout.stackReserveOffset, bytes: layout.stackReserveBytes},
    ...(layout.islandBytes ? [{offset: layout.islandOffset, bytes: layout.islandBytes}] : []),
    ...(layout.oneShotBytes ? [{offset: layout.oneShotOffset, bytes: layout.oneShotBytes}] : []),
    ...(options.runtimeMutations || []), ...(options.extraMutations || []),
  ];
  const put = (offset, value, target = frame, origin = 0) => {
    const word = BigInt(value);
    check(Number.isInteger(offset) && offset >= origin && offset + 8 <= origin + target.length &&
      word >= 0n && word <= 0xffffffffffffffffn, 'VM arena word is outside its region');
    target.writeBigUInt64LE(word, offset - origin);
  };
  check(code?.multipop && code?.longjmp && code?.memcpy && code?.exit &&
    code?.normalizeStatus && code?.load64,
  'VM arena needs its pinned call and continuation gadgets');
  const multipop = sdk + code.multipop.offset;
  const brX6 = main + MAIN_GADGETS.brX6.offset;
  const str = main + MAIN_GADGETS.str.offset;

  for (const segment of prepared) {
    const placed = layout.segments[segment.name];
    check(placed && placed.expandedCalls === segment.expanded.length &&
      placed.stackBytes === segment.stackBytes, 'VM arena changed after layout');
    const contextAt = placed.contextOffset;
    const stackAt = placed.stackOffset;
    const template = segment.kind === 'island' ? Buffer.alloc(placed.stackBytes) : null;
    const stackTarget = template || frame;
    const stackOrigin = template ? stackAt : 0;
    const stackPut = (offset, value) => put(offset, value, stackTarget, stackOrigin);
    const dynamicWrites = [];
    const callStack = index => stackAt + segment.stackOffsets[index];
    const argumentSlot = (target, argument) =>
      callStack(target) + [0, 8, 0x10, 0x18][argument];
    const defaultResult = index =>
      base + placed.resultsOffset + index * 8;
    const putCallFrame = (frameOffset, {args = [0, 0, 0, 0], fn, store,
      resultAddress, next = 0}) => {
      [0x00, 0x08, 0x10, 0x18].forEach((offset, argument) =>
        stackPut(frameOffset + offset, args[argument]));
      stackPut(frameOffset + 0x20, 0);
      stackPut(frameOffset + 0x28, 0);
      stackPut(frameOffset + 0x30, fn);
      stackPut(frameOffset + 0x38, 0);
      stackPut(frameOffset + 0x40, 0);
      stackPut(frameOffset + 0x48, brX6);
      stackPut(frameOffset + 0x50, store);
      stackPut(frameOffset + 0x58, resultAddress);
      stackPut(frameOffset + 0x60, next);
      stackPut(frameOffset + 0x68, 0);
    };

    for (const patch of segment.functionPatches) {
      const offset = callStack(patch.target) + 0x30;
      segment.expanded[patch.load].args[0] = base + offset;
      dynamicWrites.push({kind: 'function', load: patch.load, target: patch.target,
        offset, bytes: 8});
    }
    for (const patch of segment.addressPatches)
      segment.expanded[patch.target].args[patch.argument] =
        base + placed.resultsOffset + patch.nativeResult * 8;
    for (const patch of segment.forwardPatches) {
      const offset = argumentSlot(patch.target, patch.argument);
      check(!(patch.argument === 0 && patch.target <= patch.nativeResult + 1),
        'Forwarded VM x0 requires an intervening call');
      segment.expanded[patch.nativeResult].saveResultTo = base + offset;
      dynamicWrites.push({kind: 'forward', source: patch.nativeResult,
        target: patch.target, argument: patch.argument, offset, bytes: patch.bytes});
    }
    for (const patch of segment.patches) {
      const offset = argumentSlot(patch.target, patch.argument);
      const source = patch.source.address ??
        base + placed.resultsOffset + patch.source.nativeResult * 8;
      segment.expanded[patch.load].args[0] = base + offset;
      segment.expanded[patch.load].args[1] = source;
      dynamicWrites.push({kind: 'argument', load: patch.load, target: patch.target,
        argument: patch.argument, offset, bytes: patch.bytes});
    }

    put(contextAt + 0x58, multipop);
    put(contextAt + 0x68, base + stackAt);
    segment.expanded.forEach((call, index) => {
      const sp = callStack(index);
      const resultAddress = call.discardResult ? defaultResult(index) :
        call.saveResultTo ?? defaultResult(index);
      check(!(call.discardResult && call.saveResultTo !== undefined) &&
        Number.isSafeInteger(resultAddress) && resultAddress > 0 &&
        resultAddress % 8 === 0,
      'VM arena result destination is inconsistent');
      put(placed.resultsOffset + index * 8, SENTINEL);
      const next = index + 1 < segment.expanded.length ? multipop :
        segment.continuation.kind === 'exit' ? sdk + code.exit.offset : multipop;
      putCallFrame(sp, {args: call.args, fn: call.function, store: str,
        resultAddress, next});
    });

    const tail = segment.continuation;
    const finalSp = callStack(segment.expanded.length - 1);
    const tailBase = finalSp + STEP;
    const runtimeMutations = [];
    if (tail.kind === 'pivot') {
      putCallFrame(tailBase, {args: [tail.context, 1, 0, 0],
        fn: sdk + code.longjmp.offset, store: str,
        resultAddress: base + tailBase + 0x68});
    } else if (tail.kind === 'pivot-memory') {
      const longjmpFrame = tailBase + STEP;
      putCallFrame(tailBase, {args: [tail.contextAddress, 1, 0, 0],
        fn: sdk + code.load64.offset, store: str,
        resultAddress: base + longjmpFrame, next: multipop});
      putCallFrame(longjmpFrame, {args: [0, 1, 0, 0],
        fn: sdk + code.longjmp.offset, store: str,
        resultAddress: base + longjmpFrame + 0x68});
      runtimeMutations.push({offset: longjmpFrame, bytes: 16});
    } else if (tail.kind === 'branch-byte') {
      const alternateOffset = contextAt + 0xb0;
      put(alternateOffset, tail.nonzeroContext);
      const raw = !tail.normalized;
      const lastIndex = segment.expanded.length - 1;
      const lastCall = segment.expanded[lastIndex];
      const sourceResult = lastCall.saveResultTo ?? defaultResult(lastIndex);
      const frameOffset = index => tailBase + index * STEP;
      if (raw) {
        const prep = frameOffset(0), normalize = frameOffset(1),
          select = frameOffset(2), jump = frameOffset(3);
        putCallFrame(prep, {args: [base + normalize, sourceResult, 8, 0],
          fn: sdk + code.memcpy.offset, store: str,
          resultAddress: base + prep + 0x68, next: multipop});
        putCallFrame(normalize, {args: [0, 0, 0, 0],
          fn: sdk + code.normalizeStatus.offset, store: str,
          resultAddress: base + select + 0x10, next: multipop});
        putCallFrame(select, {args: [base + jump + tail.selectorByte,
          base + alternateOffset + tail.selectorByte, 0, 0],
          fn: sdk + code.memcpy.offset, store: str,
          resultAddress: base + select + 0x68, next: multipop});
        putCallFrame(jump, {args: [tail.zeroContext, 1, 0, 0],
          fn: sdk + code.longjmp.offset, store: str,
          resultAddress: base + jump + 0x68});
      } else {
        const prep = frameOffset(0), select = frameOffset(1), jump = frameOffset(2);
        putCallFrame(prep, {args: [base + select + 0x10, sourceResult, 8, 0],
          fn: sdk + code.memcpy.offset, store: str,
          resultAddress: base + prep + 0x68, next: multipop});
        putCallFrame(select, {args: [base + jump + tail.selectorByte,
          base + alternateOffset + tail.selectorByte, 0, 0],
          fn: sdk + code.memcpy.offset, store: str,
          resultAddress: base + select + 0x68, next: multipop});
        putCallFrame(jump, {args: [tail.zeroContext, 1, 0, 0],
          fn: sdk + code.longjmp.offset, store: str,
          resultAddress: base + jump + 0x68});
      }
    }

    if (template) {
      template.copy(frame, placed.templateOffset);
      proofs[segment.name] = {templateOffset: placed.templateOffset,
        templateBytes: template.length,
        templateSha256: crypto.createHash('sha256').update(template).digest('hex')};
    }
    const resultOffsets = segment.expanded.map((_, index) => placed.resultsOffset + index * 8);
    const resultAddresses = segment.expanded.map((call, index) =>
      call.discardResult ? null : call.saveResultTo ?? defaultResult(index));
    mutations.push({offset: placed.resultsOffset,
      bytes: segment.expanded.length * 8});
    for (const address of resultAddresses)
      if (address !== null && address >= base && address + 8 <= base + frame.length)
        mutations.push({offset: address - base, bytes: 8});
    for (const write of dynamicWrites)
      if (write.offset >= 0 && write.offset + write.bytes <= frame.length)
        mutations.push({offset: write.offset, bytes: write.bytes});
    for (const mutation of runtimeMutations)
      if (mutation.offset >= 0 && mutation.offset + mutation.bytes <= frame.length)
        mutations.push(mutation);
    Object.assign(proofs[segment.name] ||= {}, {
      name: segment.name, kind: segment.kind, entryContext: base + contextAt,
      entryContextOffset: contextAt, logicalCalls: segment.calls.length,
      nativeCalls: segment.expanded.length + tail.nativeCalls,
      resultOffsets, resultAddresses, logicalResultIndices: segment.logicalResultIndices,
      resultOffset: resultOffsets.at(-1), tablesOffset: placed.tablesOffset,
      stackOffset: stackAt, stackBytes: placed.stackBytes,
      stackOffsets: [...segment.stackOffsets],
      dynamicFunctions: segment.functionPatches.length, dynamicWrites,
      intrinsics: [],
      continuation: tail, controlFlow: segment.kind === 'island' ?
        'shared-call-island-template' : segment.kind === 'stackless' ?
          'reusable-stackless' : 'one-shot',
    });
  }

  for (const word of options.initialWords || [])
    put(word.offset, word.value);
  const allowedMutations = mergeRanges(mutations, frame.length);
  return {frame, proof: {kind: 'vm-combined-arena', base, bytes: frame.length,
    layout: {...layout, contexts: Object.fromEntries(layout.contexts)},
    segments: proofs, allowedMutations,
    immutableSha256: normalizedHash(frame, allowedMutations)}};
}

function auditVMArena(frame, proof) {
  check(Buffer.isBuffer(frame) && proof?.kind === 'vm-combined-arena' &&
    frame.length === proof.bytes && Array.isArray(proof.allowedMutations),
  'VM combined-arena audit does not match its proof');
  const templates = {};
  for (const segment of Object.values(proof.segments)) if (segment.templateOffset !== undefined) {
    const bytes = frame.subarray(segment.templateOffset,
      segment.templateOffset + segment.templateBytes);
    templates[segment.name] = crypto.createHash('sha256').update(bytes).digest('hex') ===
      segment.templateSha256;
  }
  return {immutableMatches: normalizedHash(frame, proof.allowedMutations) === proof.immutableSha256,
    templates, templatesMatch: Object.values(templates).every(Boolean),
    mutableBytes: proof.allowedMutations.reduce((sum, range) => sum + range.bytes, 0)};
}

module.exports = {layoutVMArena, buildVMArena, auditVMArena};
