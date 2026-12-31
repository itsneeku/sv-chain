// Hand-verified against the kernel ABI (linux/netlink.h's `sockaddr_nl`, linux/if_packet.h's
// `sockaddr_ll`): there is no Python oracle for these, because CPython's own `socket.bind()`
// builds them internally from a tuple rather than raw bytes. The byte-order trap this guards
// is real: an inverted `sll_protocol` byte-swap silently binds the wrong EtherType and no
// compiler catches it (see the comment on `encodeSockaddrLl`).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeSockaddrNl } from '../../src/radio/netlink.ts';
import { encodeSockaddrLl, htons } from '../../src/radio/packet.ts';

function toHex(data: Uint8Array): string {
  return Buffer.from(data).toString('hex');
}

test('sockaddr_nl: family=AF_NETLINK(16), pid and groups little-endian', () => {
  // family=16,pad=0 -> 1000 0000 LE u16; pid=0x00000001; groups=0x00000002
  assert.equal(toHex(encodeSockaddrNl(1, 2)), '10000000' + '01000000' + '02000000');
});

test('sockaddr_ll: ETH_P_ALL (0x0003) lands on the wire as big-endian 00 03', () => {
  const addr = encodeSockaddrLl(7, htons(0x0003));
  // family=17 LE, protocol network-order 00 03, ifindex=7 LE, then 12 zero bytes.
  assert.equal(toHex(addr.slice(0, 8)), '1100' + '0003' + '07000000');
  assert.deepEqual(addr.slice(8), new Uint8Array(12));
});
