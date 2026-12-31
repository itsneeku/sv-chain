/**
 * The rtnetlink calls the seam needs: bring a vif up, give it a hardware address, give it an
 * IP address, and pin a neighbour (so the console's reply never waits on an ARP round trip
 * the LDN link-local subnet won't carry). `Station.configureAddress`'s static-IP-fallback
 * quirk also touches sysctl and the local routing table directly — see `quirks.ts` — since
 * ns2jb's own `tune_iface` does the same rather than going through rtnetlink for those.
 */

import { trace } from '../log.ts';
import type { MacAddress } from './driver.ts';
import { NlaBuilder } from './nla.ts';
import { NetlinkSocket, NETLINK_ROUTE, NLM_F_CREATE, NLM_F_EXCL } from './netlink.ts';
import { concat } from './socket-provider.ts';
import type { SocketProvider } from './socket-provider.ts';

const RTM_NEWLINK = 16;
const RTM_NEWADDR = 20;
const RTM_NEWNEIGH = 28;
const RTM_DELNEIGH = 29;

const IFLA_ADDRESS = 1;

const IFA_LOCAL = 2;
const IFA_BROADCAST = 4;

const NDA_DST = 1;
const NDA_LLADDR = 2;

const IFA_F_PERMANENT = 128;
const RT_SCOPE_UNIVERSE = 0;

const AF_UNSPEC = 0;
const AF_INET = 2;

const NUD_PERMANENT = 128;

const IFF_UP = 1;

function parseIpv4(ip: string): Uint8Array {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    throw new Error(`bad IPv4 address: ${ip}`);
  }
  return new Uint8Array(parts);
}

export class RouteController {
  private readonly sock: NetlinkSocket;

  private constructor(sock: NetlinkSocket) {
    this.sock = sock;
  }

  static async connect(client: SocketProvider): Promise<RouteController> {
    return new RouteController(await NetlinkSocket.connect(client, NETLINK_ROUTE));
  }

  async close(): Promise<void> {
    await this.sock.close();
  }

  private async updateLink(ifindex: number, flags: number, change: number, attrs: NlaBuilder, label: string): Promise<void> {
    const header = new Uint8Array(16);
    const view = new DataView(header.buffer);
    header[0] = AF_UNSPEC;
    header[1] = 0; // pad
    view.setUint16(2, 0, true); // type
    view.setInt32(4, ifindex, true);
    view.setUint32(8, flags >>> 0, true);
    view.setUint32(12, change >>> 0, true);
    await this.sock.request(RTM_NEWLINK, concat(header, attrs.build()), 0, label);
  }

  async up(ifindex: number): Promise<void> {
    await this.updateLink(ifindex, IFF_UP, IFF_UP, new NlaBuilder(), 'RTM_NEWLINK (bring the interface up)');
    trace({ rec: 'vif', state: 'up', ifindex });
  }

  async setMac(ifindex: number, address: MacAddress): Promise<void> {
    await this.updateLink(ifindex, 0, 0, new NlaBuilder().bytes(IFLA_ADDRESS, address), 'RTM_NEWLINK (set the hardware address)');
  }

  async addAddress(ifindex: number, local: string, broadcast: string, prefixLength: number): Promise<void> {
    const attrs = new NlaBuilder().bytes(IFA_LOCAL, parseIpv4(local)).bytes(IFA_BROADCAST, parseIpv4(broadcast));
    const header = new Uint8Array(8);
    header[0] = AF_INET;
    header[1] = prefixLength;
    header[2] = IFA_F_PERMANENT;
    header[3] = RT_SCOPE_UNIVERSE;
    new DataView(header.buffer).setUint32(4, ifindex >>> 0, true);
    await this.sock.request(RTM_NEWADDR, concat(header, attrs.build()), NLM_F_CREATE | NLM_F_EXCL, 'RTM_NEWADDR');
  }

  async addNeighbor(ifindex: number, ip: string, mac: MacAddress): Promise<void> {
    const attrs = new NlaBuilder().bytes(NDA_DST, parseIpv4(ip)).bytes(NDA_LLADDR, mac);
    await this.sock.request(RTM_NEWNEIGH, concat(ndmsg(ifindex, NUD_PERMANENT), attrs.build()), NLM_F_CREATE | NLM_F_EXCL, 'RTM_NEWNEIGH');
  }

  async removeNeighbor(ifindex: number, ip: string, mac: MacAddress): Promise<void> {
    const attrs = new NlaBuilder().bytes(NDA_DST, parseIpv4(ip)).bytes(NDA_LLADDR, mac);
    await this.sock.request(RTM_DELNEIGH, concat(ndmsg(ifindex, NUD_PERMANENT), attrs.build()), 0, 'RTM_DELNEIGH');
  }
}

function ndmsg(ifindex: number, state: number): Uint8Array {
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  out[0] = AF_INET;
  // out[1..4] pad
  view.setInt32(4, ifindex, true);
  view.setUint16(8, state, true);
  out[10] = 0; // flags
  out[11] = 0; // ndm_type
  return out;
}
