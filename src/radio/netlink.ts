/**
 * A netlink socket, opened through a `SocketProvider` (the dumb `open`/`bind`/`setsockopt`/
 * `send`/`close` sub-seam `ffi-socket-provider.ts` implements). Everything netlink-specific —
 * `nlmsghdr` framing, matching replies to requests by sequence number, collecting a dump's
 * messages up to its `NLMSG_DONE`, demultiplexing unsolicited (sequence 0) notifications —
 * lives here, never below the `SocketProvider` seam. A bug here can only ever produce wrong
 * bytes on the wire, never a wrong idea about nl80211.
 */

import { constants as osConstants } from 'node:os';
import { deadline, trace } from '../log.ts';
import { getString, getU32, parseAttributes } from './nla.ts';
import { concat, type SocketProvider } from './socket-provider.ts';

/** Negative netlink NLMSG_ERROR payloads are `-errno`; name them instead of leaving a bare
 * number, so a permission problem (EPERM) doesn't look identical to a busy resource (EBUSY). */
const ERRNO_NAMES = new Map<number, string>(Object.entries(osConstants.errno).map(([name, code]) => [code as number, name]));
function errnoName(code: number): string {
  return ERRNO_NAMES.get(code) ?? `errno ${code}`;
}

/** How long a single request/reply round trip may take before it is reported as stuck rather
 * than left to hang silently. Generous — this is a last-resort backstop, not a tuned budget. */
const NETLINK_REQUEST_TIMEOUT_MS = 8_000;

export const AF_NETLINK = 16;
const SOCK_RAW = 3;
export const NETLINK_ROUTE = 0;
export const NETLINK_GENERIC = 16;

const SOL_NETLINK = 270;
const NETLINK_ADD_MEMBERSHIP = 1;
const NETLINK_CAP_ACK = 10;
const NETLINK_EXT_ACK = 11;

export const NLM_F_REQUEST = 1;
export const NLM_F_ACK = 4;
const NLM_F_ROOT = 0x100;
const NLM_F_MATCH = 0x200;
export const NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH;
export const NLM_F_CREATE = 0x400;
export const NLM_F_EXCL = 0x200;

/** Set on an NLMSG_ERROR when the kernel echoed only the request's 16-byte header back,
 * rather than the whole request. `NETLINK_CAP_ACK` (set in `connect`) asks for exactly that,
 * but the flag is what says so, so both shapes are handled. */
const NLM_F_CAPPED = 0x100;
/** Set on an NLMSG_ERROR when ext-ack TLVs follow the echoed request. Shares its value with
 * NLM_F_MATCH and NLM_F_EXCL, which are request flags — the meaning is per direction. */
const NLM_F_ACK_TLVS = 0x200;

const NLMSGERR_ATTR_MSG = 1;
const NLMSGERR_ATTR_OFFS = 2;

const NLMSG_ERROR = 2;
const NLMSG_DONE = 3;

export interface NetlinkMessage {
  type: number;
  flags: number;
  payload: Uint8Array;
}

/** An NLMSG_ERROR, decoded. `code` is the kernel's own value: 0 for a plain ack, otherwise
 * negative errno. `message` is the kernel's own explanation of what it objected to, which is
 * the whole reason `NETLINK_EXT_ACK` is turned on. */
export interface NetlinkError {
  code: number;
  message?: string;
  /** Byte offset into the request the kernel pointed at (NLMSGERR_ATTR_OFFS). */
  offset?: number;
}

/**
 * Decodes an NLMSG_ERROR payload (everything after the 16-byte nlmsghdr).
 *
 * Layout: a 4-byte error code, then the echoed request — just its 16-byte header when
 * NLM_F_CAPPED is set, the whole original message when it is not — then, when NLM_F_ACK_TLVS
 * is set, the ext-ack attributes, starting on the next 4-byte boundary.
 */
export function parseNetlinkError(payload: Uint8Array, flags: number): NetlinkError {
  if (payload.length < 4) return { code: 0 };
  const view = new DataView(payload.buffer, payload.byteOffset, payload.length);
  const code = view.getInt32(0, true);
  if ((flags & NLM_F_ACK_TLVS) === 0) return { code };

  let echoed = 16;
  if ((flags & NLM_F_CAPPED) === 0 && payload.length >= 8) {
    echoed = Math.max(16, view.getUint32(4, true));
  }
  const start = (4 + echoed + 3) & ~3;
  if (start >= payload.length) return { code };

  const attrs = parseAttributes(payload.subarray(start));
  const message = getString(attrs, NLMSGERR_ATTR_MSG);
  const offset = getU32(attrs, NLMSGERR_ATTR_OFFS);
  const out: NetlinkError = { code };
  if (message) out.message = message;
  if (offset !== undefined) out.offset = offset;
  return out;
}

/** The sentence a failed request throws. Names the command, keeps the numeric code, and
 * quotes whatever the kernel said about it. */
export function formatNetlinkError(label: string, error: NetlinkError): string {
  let out = `${label} failed: ${errnoName(-error.code)} (${error.code})`;
  if (error.message) out += ` \u2014 ${JSON.stringify(error.message)}`;
  if (error.offset !== undefined) out += ` at request offset ${error.offset}`;
  return out;
}

function u32le(v: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, v >>> 0, true);
  return out;
}

function i32le(v: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setInt32(0, v, true);
  return out;
}

export function encodeSockaddrNl(pid: number, groups: number): Uint8Array {
  const out = new Uint8Array(12); // struct sockaddr_nl: family(2) + pad(2) + pid(4) + groups(4)
  const view = new DataView(out.buffer);
  view.setUint16(0, AF_NETLINK, true); // nl_family
  view.setUint16(2, 0, true); // nl_pad
  view.setUint32(4, pid >>> 0, true); // nl_pid
  view.setUint32(8, groups >>> 0, true); // nl_groups
  return out;
}

type Collecting = {
  messages: NetlinkMessage[];
  /** What to call this request if it fails: the caller's command name. */
  label: string;
  resolve: (m: NetlinkMessage[]) => void;
  reject: (e: Error) => void;
};

/** One connected AF_NETLINK socket. */
export class NetlinkSocket {
  private readonly client: SocketProvider;
  private readonly handle: number;
  private nextSeq = 1;
  private pending = new Map<number, Collecting>();
  private eventSink?: (m: NetlinkMessage) => void;

  private constructor(client: SocketProvider, handle: number) {
    this.client = client;
    this.handle = handle;
    client.onData(handle, (payload) => this.onDatagram(payload));
  }

  static async connect(client: SocketProvider, netlinkFamily: number): Promise<NetlinkSocket> {
    const handle = await client.open(AF_NETLINK, SOCK_RAW, netlinkFamily);
    await client.setsockopt(handle, SOL_NETLINK, NETLINK_CAP_ACK, u32le(1));
    await client.setsockopt(handle, SOL_NETLINK, NETLINK_EXT_ACK, u32le(1));
    await client.bind(handle, encodeSockaddrNl(0, 0)); // pid 0: let the kernel autoassign
    return new NetlinkSocket(client, handle);
  }

  async addMembership(group: number): Promise<void> {
    await this.client.setsockopt(this.handle, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, u32le(group));
  }

  /** Every later unsolicited (sequence-0) message is sent here instead of being dropped. */
  forwardEvents(sink: (m: NetlinkMessage) => void): void {
    this.eventSink = sink;
  }

  async close(): Promise<void> {
    await this.client.closeHandle(this.handle);
  }

  /** Sends one request and resolves with its reply messages (a `doit` command's own reply,
   * if it has one, or a `dumpit`'s whole list) once the kernel's ack/error or NLMSG_DONE for
   * this sequence number arrives. `label` is the caller's name for the command, so a failure
   * says which one failed instead of only how. */
  async request(msgType: number, payload: Uint8Array, flags = 0, label?: string): Promise<NetlinkMessage[]> {
    const seq = this.nextSeq++;
    const named = label ?? `netlink type=${msgType}`;
    const what = `${named} seq=${seq}`;
    const reply = new Promise<NetlinkMessage[]>((resolve, reject) => {
      this.pending.set(seq, { messages: [], label: named, resolve, reject });

      const allFlags = flags | NLM_F_REQUEST | NLM_F_ACK;
      const length = 16 + payload.length;
      const header = new Uint8Array(16);
      const view = new DataView(header.buffer);
      view.setUint32(0, length, true);
      view.setUint16(4, msgType, true);
      view.setUint16(6, allFlags, true);
      view.setUint32(8, seq, true);
      view.setUint32(12, 0, true); // pid: not used to route replies on this fd

      this.client.send(this.handle, concat(header, payload)).catch((e) => {
        this.pending.delete(seq);
        reject(e);
      });
    });
    const started = performance.now();
    try {
      const messages = await deadline(reply, NETLINK_REQUEST_TIMEOUT_MS, what);
      trace({ rec: 'netlink-reply', type: msgType, seq, ms: Math.round(performance.now() - started) });
      return messages;
    } catch (err) {
      this.pending.delete(seq); // a late reply after we gave up must not resolve a promise nobody awaits
      trace({ rec: 'netlink-error', type: msgType, seq, ms: Math.round(performance.now() - started), error: err instanceof Error ? err.message : String(err) });
      throw err;
    }
  }

  private onDatagram(data: Uint8Array): void {
    // One recv() can carry several nlmsghdrs back to back (a dump's replies, in particular).
    let offset = 0;
    while (data.length - offset >= 16) {
      const view = new DataView(data.buffer, data.byteOffset + offset);
      const length = view.getUint32(0, true);
      if (length < 16 || offset + length > data.length) break;
      const msgType = view.getUint16(4, true);
      const flags = view.getUint16(6, true);
      const seq = view.getUint32(8, true);
      const payload = data.slice(offset + 16, offset + length);

      this.onMessage(seq, { type: msgType, flags, payload });
      offset += length;
    }
  }

  private onMessage(seq: number, msg: NetlinkMessage): void {
    if (seq === 0) {
      this.eventSink?.(msg);
      return;
    }

    const collecting = this.pending.get(seq);
    if (msg.type === NLMSG_ERROR) {
      if (!collecting) return;
      this.pending.delete(seq);
      const error = parseNetlinkError(msg.payload, msg.flags);
      if (error.code !== 0) collecting.reject(new Error(formatNetlinkError(collecting.label, error)));
      else collecting.resolve(collecting.messages);
    } else if (msg.type === NLMSG_DONE) {
      if (!collecting) return;
      this.pending.delete(seq);
      collecting.resolve(collecting.messages);
    } else {
      collecting?.messages.push(msg);
    }
  }
}

export { i32le, u32le };
