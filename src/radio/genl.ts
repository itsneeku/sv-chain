/**
 * Generic netlink: resolve a family name to its numeric id through the kernel's "nlctrl"
 * family (always id 16), then send genlmsghdr + attributes requests to it.
 */

import { NlaBuilder, parseAttributes, getU16, getU32, getString } from './nla.ts';
import { NetlinkSocket, NLM_F_DUMP } from './netlink.ts';

const GENL_ID_CTRL = 16;
const CTRL_CMD_GETFAMILY = 3;
const CTRL_ATTR_FAMILY_ID = 1;
const CTRL_ATTR_FAMILY_NAME = 2;
const CTRL_ATTR_MCAST_GROUPS = 7;
const CTRL_ATTR_MCAST_GRP_NAME = 1;
const CTRL_ATTR_MCAST_GRP_ID = 2;

export interface GenlMessage {
  cmd: number;
  attrs: Map<number, Uint8Array>;
}

function buildGenl(cmd: number, body: NlaBuilder): Uint8Array {
  const header = new Uint8Array(4);
  header[0] = cmd;
  header[1] = 1; // version
  const out = new Uint8Array(4 + body.build().length);
  out.set(header, 0);
  out.set(body.build(), 4);
  return out;
}

function parseGenl(payload: Uint8Array): GenlMessage {
  const cmd = payload[0] ?? 0;
  const attrs = payload.length > 4 ? parseAttributes(payload.slice(4)) : new Map();
  return { cmd, attrs };
}

export async function resolveFamily(
  sock: NetlinkSocket,
  name: string,
): Promise<{ familyId: number; groups: Map<string, number> }> {
  const body = new NlaBuilder().string(CTRL_ATTR_FAMILY_NAME, name);
  const replies = await sock.request(GENL_ID_CTRL, buildGenl(CTRL_CMD_GETFAMILY, body), 0, `CTRL_CMD_GETFAMILY(${name})`);
  const reply = replies[0];
  if (!reply) throw new Error(`no such netlink family: ${name}`);
  const genl = parseGenl(reply.payload);

  const familyId = getU16(genl.attrs, CTRL_ATTR_FAMILY_ID);
  if (familyId === undefined) throw new Error(`GETFAMILY(${name}) had no id`);

  const groups = new Map<string, number>();
  const raw = genl.attrs.get(CTRL_ATTR_MCAST_GROUPS);
  if (raw) {
    // An array of nested attributes, each a one-group TLV list; nl80211 has few enough
    // groups that an index-keyed array (rather than a true list type) is not worth more than
    // this loop.
    let offset = 0;
    while (raw.length - offset >= 4) {
      const view = new DataView(raw.buffer, raw.byteOffset + offset);
      const len = view.getUint16(0, true);
      if (len < 4 || offset + len > raw.length) break;
      const group = parseAttributes(raw.slice(offset + 4, offset + len));
      const groupName = getString(group, CTRL_ATTR_MCAST_GRP_NAME);
      const groupId = getU32(group, CTRL_ATTR_MCAST_GRP_ID);
      if (groupName !== undefined && groupId !== undefined) groups.set(groupName, groupId);
      offset += (len + 3) & ~3;
    }
  }

  return { familyId, groups };
}

export async function genlRequest(
  sock: NetlinkSocket,
  family: number,
  cmd: number,
  body: NlaBuilder,
  dump = false,
  label?: string,
): Promise<GenlMessage[]> {
  const replies = await sock.request(family, buildGenl(cmd, body), dump ? NLM_F_DUMP : 0, label);
  return replies.map((r) => parseGenl(r.payload));
}
