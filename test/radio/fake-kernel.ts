// A netlink kernel that answers from a script, sitting under the real `SocketProvider` seam.
//
// Everything above that seam — `netlink.ts`, `genl.ts`, `nl80211.ts` — is the code under
// test, unmodified: the fake sees exactly the bytes a run would put on the socket, and the
// tests assert on those bytes as well as on what the parsers make of the replies.
//
// It starts in the worst case on purpose: it answers nothing unless the test's responder says
// to, so a request nobody scripted hangs rather than quietly succeeding.

import type { SocketProvider } from '../../src/radio/socket-provider.ts';

export interface FakeRequest {
  /** nlmsg_type: a netlink family id, or the generic-netlink family for a genl request. */
  type: number;
  flags: number;
  seq: number;
  /** Everything after the 16-byte nlmsghdr. */
  payload: Uint8Array;
}

/** Builds one complete netlink message: a 16-byte nlmsghdr and its payload. */
export function nlmsg(type: number, flags: number, seq: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(16 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, out.length, true);
  view.setUint16(4, type, true);
  view.setUint16(6, flags, true);
  view.setUint32(8, seq, true);
  view.setUint32(12, 0, true);
  out.set(payload, 16);
  return out;
}

/** A generic-netlink payload: genlmsghdr (cmd, version, 2 bytes reserved) then attributes. */
export function genlPayload(cmd: number, attrs: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + attrs.length);
  out[0] = cmd;
  out[1] = 1;
  out.set(attrs, 4);
  return out;
}

/** One netlink attribute, padded to 4 bytes. Hand-rolled rather than reusing `NlaBuilder`, so
 * the encoder being tested is not also the thing generating the fixtures. */
export function attr(type: number, value: Uint8Array): Uint8Array {
  const len = 4 + value.length;
  const out = new Uint8Array((len + 3) & ~3);
  const view = new DataView(out.buffer);
  view.setUint16(0, len, true);
  view.setUint16(2, type, true);
  out.set(value, 4);
  return out;
}

export function u16(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value, true);
  return out;
}

export function u32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, true);
  return out;
}

export function bytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const NLMSG_ERROR = 2;
const NLMSG_DONE = 3;
export const NLM_F_MULTI = 2;
export const NLM_F_CAPPED = 0x100;
export const NLM_F_ACK_TLVS = 0x200;

/** The kernel's ack for a `doit` command: an NLMSG_ERROR carrying 0. */
export function ackFor(request: FakeRequest): Uint8Array {
  return nlmsg(NLMSG_ERROR, NLM_F_CAPPED, request.seq, bytes(u32(0), echoedHeader(request)));
}

/** An NLMSG_ERROR carrying `code` (negative errno) and, optionally, ext-ack TLVs. */
export function errorFor(
  request: FakeRequest,
  code: number,
  options: { message?: string; offset?: number; capped?: boolean } = {},
): Uint8Array {
  const capped = options.capped ?? true;
  const tlvs: Uint8Array[] = [];
  if (options.message !== undefined) {
    const encoded = new TextEncoder().encode(options.message);
    tlvs.push(attr(1 /* NLMSGERR_ATTR_MSG */, bytes(encoded, new Uint8Array(1))));
  }
  if (options.offset !== undefined) tlvs.push(attr(2 /* NLMSGERR_ATTR_OFFS */, u32(options.offset)));

  const echoed = capped ? echoedHeader(request) : bytes(echoedHeader(request), request.payload);
  const codeBytes = new Uint8Array(4);
  new DataView(codeBytes.buffer).setInt32(0, code, true);
  // The kernel aligns the whole message before appending the TLVs.
  const body = bytes(codeBytes, echoed);
  const padded = new Uint8Array((body.length + 3) & ~3);
  padded.set(body);

  let flags = 0;
  if (capped) flags |= NLM_F_CAPPED;
  if (tlvs.length) flags |= NLM_F_ACK_TLVS;
  return nlmsg(NLMSG_ERROR, flags, request.seq, bytes(padded, ...tlvs));
}

export function doneFor(request: FakeRequest): Uint8Array {
  return nlmsg(NLMSG_DONE, NLM_F_MULTI, request.seq, u32(0));
}

/**
 * The 16-byte header of the request being answered, as the kernel echoes it back: verbatim,
 * so `nlmsg_len` is still the *whole* original request's length even when only the header
 * was copied. That is why NLM_F_CAPPED has to be read rather than inferred from the length.
 */
function echoedHeader(request: FakeRequest): Uint8Array {
  return nlmsg(request.type, request.flags, request.seq, request.payload).slice(0, 16);
}

const AF_NETLINK = 16;

export class FakeKernel implements SocketProvider {
  /**
   * Every netlink request sent, in order, for a test to assert on. Only AF_NETLINK handles
   * appear here: an AF_PACKET frame is not an nlmsghdr, and parsing one as if it were would
   * fill this list with nonsense. Those are in `sends`.
   */
  readonly requests: FakeRequest[] = [];
  /** Every send on every handle, exactly as the caller wrote it. */
  readonly sends: { handle: number; bytes: Uint8Array }[] = [];
  private readonly listeners = new Map<number, (payload: Uint8Array) => void>();
  private readonly netlinkHandles = new Set<number>();
  private nextHandle = 1;
  private readonly respond: (request: FakeRequest, handle: number) => Uint8Array[];

  /** `respond` returns the complete netlink messages to deliver, or none to leave the caller
   * waiting — an unscripted request must not quietly succeed. `handle` tells apart the several
   * sockets one driver opens (nl80211, rtnetlink, AF_PACKET), which answer different things. */
  constructor(respond: (request: FakeRequest, handle: number) => Uint8Array[]) {
    this.respond = respond;
  }

  async open(domain: number): Promise<number> {
    const handle = this.nextHandle++;
    if (domain === AF_NETLINK) this.netlinkHandles.add(handle);
    return handle;
  }

  async bind(): Promise<void> {}

  async setsockopt(): Promise<void> {}

  async closeHandle(): Promise<void> {}

  async close(): Promise<void> {}

  onData(handle: number, listener: (payload: Uint8Array) => void): () => void {
    this.listeners.set(handle, listener);
    return () => this.listeners.delete(handle);
  }

  onClosed(): () => void {
    return () => {};
  }

  /** Pushes something the caller never asked for: a multicast event, or an inbound frame on an
   * AF_PACKET handle. Nothing is parsed; the bytes arrive as they are given. */
  deliver(handle: number, ...messages: Uint8Array[]): void {
    const listener = this.listeners.get(handle);
    if (listener) for (const message of messages) listener(message);
  }

  async send(handle: number, payload: Uint8Array): Promise<number> {
    this.sends.push({ handle, bytes: payload.slice() });
    if (!this.netlinkHandles.has(handle) || payload.length < 16) return payload.length;

    const view = new DataView(payload.buffer, payload.byteOffset, payload.length);
    const request: FakeRequest = {
      type: view.getUint16(4, true),
      flags: view.getUint16(6, true),
      seq: view.getUint32(8, true),
      payload: payload.slice(16),
    };
    this.requests.push(request);
    const replies = this.respond(request, handle);
    queueMicrotask(() => this.deliver(handle, ...replies));
    return payload.length;
  }
}

export const GENL_ID_CTRL = 16;
export const CTRL_CMD_NEWFAMILY = 1;
export const CTRL_ATTR_FAMILY_ID = 1;
export const NL80211_FAMILY_ID = 28;

/** The GETFAMILY exchange every `Nl80211.connect()` starts with. No multicast groups: this
 * fake delivers events by hand, so there is nothing to subscribe to. */
export function familyReply(request: FakeRequest): Uint8Array[] {
  const payload = genlPayload(CTRL_CMD_NEWFAMILY, attr(CTRL_ATTR_FAMILY_ID, u16(NL80211_FAMILY_ID)));
  return [nlmsg(GENL_ID_CTRL, 0, request.seq, payload), ackFor(request)];
}
