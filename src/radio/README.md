# @sv-chain/radio

`driver.ts` is the one platform seam (see its own header comment). `linux.ts` is the live-proven
driver; `esp32.ts` is a second one, host-side only and never run (see below). `linux.ts` is
built on a small internal sub-seam, `SocketProvider`
(`socket-provider.ts`): `open`/`bind`/`setsockopt`/`send`/`closeHandle` plus a `onData`/
`onClosed` event pair. Everything above that line — `netlink.ts`, `genl.ts`, `nla.ts`,
`nl80211.ts`, `rtnetlink.ts`, `packet.ts`, `radiotap.ts` — is pure protocol logic with no
system calls in it; a bug there can only ever produce wrong bytes, never a wrong idea about
nl80211. The only thing below that line is `ffi-socket-provider.ts`.

## Why `node:ffi`, not a separate privileged process

Node has no `AF_NETLINK` and no `AF_PACKET` (`node:dgram` only does `udp4`/`udp6`), so
something has to call `socket(2)` directly. Earlier this package did that through a small
Rust helper process (`sv-chain-radiod`) talking over a unix socket. Node 26.9 ships `node:ffi`
(experimental, undocumented, but real — verified directly against this project's kernel, not
assumed): it opens `AF_NETLINK`/`SOCK_RAW` unprivileged and can drive `bind`/`setsockopt`/
`send`/`recv` straight against libc. That removes the separate process and the unix-socket
wire protocol entirely; `ffi-socket-provider.ts` is ~150 lines where the Rust crate used to be
a few hundred plus a build step.

`socket`/`bind`/`setsockopt`/`send`/`closeHandle` are fast calls, made directly from the
calling thread. `recv` is not: it is a blocking foreign call through `node:ffi`, and libuv
cannot poll these fds for us (`uv_guess_handle` only recognizes AF_INET/AF_INET6/AF_UNIX,
so `net.Socket({fd})`/`dgram.bind({fd})` both refuse them). So every handle that anyone calls
`onData` on gets its own worker thread blocked in `recv()`, bounded by `SO_RCVTIMEO` so it can
periodically check for a stop request. See `recv-worker.ts` for the close-race this exists to
avoid, and why the two obvious fixes (`shutdown()`, closing from another thread) don't work
for these socket families on this kernel — both were tested here, not assumed from docs.

## Privilege: ambient capabilities, not root

`AF_PACKET` needs `CAP_NET_RAW` *to open*; nl80211's admin commands (`NEW_INTERFACE`,
`CONNECT`, `NEW_KEY`, ...) need `CAP_NET_ADMIN` **at send time** — `netlink_capable()` checks
the sending process's current credentials on every admin request, not just whoever opened the
socket. That means "run as root, open the sockets, then drop to an unprivileged user" does
**not** work for the netlink half of this: the dropped-to process would get `EPERM` on its
first `NEW_INTERFACE`. (`AF_PACKET` is the opposite — `CAP_NET_RAW` is checked once at
`socket()` time, so a dropped process keeps a packet socket it already opened; that asymmetry
is real, not a bug to "fix" into consistency.)

The supported way to run anything in this package that touches hardware is ambient
capabilities, which is strictly less privilege than the root-owned stacks that came before
it. `npm run radio` wraps exactly this:

```sh
sudo setpriv --reuid=$(id -u) --regid=$(id -g) --init-groups \
  --inh-caps=+net_admin,+net_raw --ambient-caps=+net_admin,+net_raw \
  node --disable-warning=ExperimentalWarning src/cli/cli.ts doctor
```

The process runs as the calling user the whole time; `sudo` is only there to grant the two
capabilities, not to hand out root.

## A known limitation: no reliable `errno`

A separate `__errno_location()` FFI call reads back `0` after a failed call, every time this
was tried (same pointer fetched once and reused, no intervening calls) — not a timing
artifact, reproduced deliberately. `recv-worker.ts`'s "is this fd actually dead" check works
around that with elapsed-time heuristics instead of reading the real error. Everywhere else
(`ffi-socket-provider.ts`'s `bind`/`setsockopt`/`send`), a negative return is reported as a
plain failure with no OS error code attached. If a future Node release exposes `errno`
reliably through this API, replace those generic messages — don't assume today's workaround
still matters once that's true.

## The ESP32 driver: written, tested, never run

`esp32.ts`, `esp32-link.ts`, `esp32-protocol.ts` and `esp32-serial.ts` are a second driver,
for an external ESP32 board running pokeldn's own firmware (`firmware/esp32/`). **No board
exists for this project, so none of it has ever moved a packet.** It is here so that when one
arrives the job is flashing and debugging, not writing.

Opt in with `sv-chain <command> --radio esp32 --port /dev/ttyACM0`. Everything defaults to the
Linux driver; nothing about today's working path changes.

What it covers: HELLO, CHANNEL, STA_JOIN, STOP, ETH_TX, SNIFF, STATUS, ALIVE, and the inbound
INFO, RESULT, LOG, RX_MGMT, RX_ETH, LINK, STATUS and RX_SNIFF. Not covered, on purpose: BAUD
(so the line stays at the firmware's 115200), AP_START and AP_KICK (we join, we never host),
RAW_TX, BENCH, LED, DISPLAY, BEACON, BLE, and CREDIT flow control.

Three things make it diverge from `linux.ts`, each explained where it happens:
`STA_JOIN` carries the CCMP key, so `associate()` is deferred until the first `setKey()`;
the firmware joins by BSSID, which this driver takes from its own scan; and there is no host
network interface, so `configureAddress`, `addNeighbor` and `setAuthorized` do nothing.

`test/radio/esp32-station.test.ts` drives the whole `Station` lifecycle against `FakeBoard`,
which starts in the worst case (boot banner, split reads, a half-delivered frame, a bad
checksum, out-of-order replies). It proves the host side agrees with itself; it proves nothing
about a board. A byte-diff gate covered every buffer against pokeldn's own
`esp32.py` — the host code that has talked to real firmware — but needs that Python stack to
run, so no test in this repository drives it.
