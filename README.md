# sv-chain

load kaiHEN through pokemon Scarlet and Violet

basically a port of [so1anum/ns2jb](https://gitlab.com/so1anum/ns2jb)

## Requirements

- **Pokémon Scarlet or Violet 4.0.0 (NS1 version)**
  - if the game runs well, you have the NS2 version.
  - you want to do a local version match using a modded NS1 and [Knight1/match-version-unlocker](https://github.com/Knight1/match-version-unlocker) 
- **NS2 on firmware 23.0.1** with an SD card in it
- **Node 26+** on a **Linux** machine/VM
- A Wi-Fi card (preferrably USB) that can do monitor and station mode
  - `npm run doctor` can probably figure it out
  - Raspberry Pi and Mac built-in Wi-Fi will not work
- A [kaiHEN](https://github.com/ouncebrew/kaihen) release, unzipped into
  `res/kaihen/`
- Your `prod.keys` at `res/prod.keys`

## How to run

Host a **Union Circle** lobby on the NS2

```sh
npm install
sudo ufw allow in on ldnclient   # once; the link is UDP and a firewall eats it
npm run kaihen
```

First time takes a while to transfer the kaiHEN release to the SD card

## Troubleshooting
- If it fails, make a new lobby and try again
- If it fails again, relaunch the game
- Keep your console close to your wifi card
- Turn airplane mode on with wi-fi on
- Turn off autosave

### root?

sv-chain does not run as root. It needs `CAP_NET_ADMIN` to create the station
interface, associate and install the key, and `CAP_NET_RAW` to sniff beacons. A
process cannot grant itself a capability, so one `sudo` is unavoidable: the radio
commands ask for it, then `setpriv` hands control straight back to your own user
holding only those two.

## How does it work

### Bug 1 - Base leak, Port-2 type-6 [Pokemon SV]

A Port-2 type-6 message carries a 1-byte count at body offset `+0xc4`. Nothing clamps it to the fixed 4-element arrays the parser fills. The handler loops `count` times reading qwords at `body+0xa0+8*i`, so `i=10` reads the dispatcher's saved `x29` and `i=11` reads its saved `x30`. Each qword goes into the matched node's member list at `node+0x170` as an 8-byte member ID. A later type-3 message queues one type-9 reply per stored ID, and those replies go back out on the wire. Subtract the return site for the loop the packet arrived on, `0x1954ae0` for unicast or `0x1954ab8` for broadcast, and the result is `main`'s load address.

### Bug 2 - Stack buffer overflow in the reliable ACK receive handlers [Pia]

Both reliable-ACK handlers copy a peer-controlled length of up to 1,431 bytes into a stack buffer. The named array is 508 bytes on unicast and 512 on broadcast. From buffer start to saved `x29` is 516 and 520. A length check does run first, but it compares against the `0x5a0` packet size instead of the buffer size, so any length from 532 bytes up still reaches saved `x30`. Neither handler has a stack canary or PAC. Six callee-saved registers, `x24` through `x19`, occupy 48 bytes between the LR slot and the caller's frame. The overflow overwrites those too, and the epilogue restores them before `ret`. Each ACK therefore runs one self-contained chain and returns through `longjmp`, and the game keeps running.

Reaching the handler needs a registered, non-local station inside the receive window. `FUN_71006efc2c` checks packet framing, zlib, station membership and length, then calls vtable slot `+0x68`. The broadcast handler adds a bitmap check before its copy.

## Credits

[so1anum/ns2jb](https://gitlab.com/so1anum/ns2jb)

[ouncebrew/kaihen](https://github.com/ouncebrew/kaihen) 

[Decryptu/pokeldn](https://github.com/Decryptu/pokeldn)

[kinnay/LDN](https://github.com/kinnay/LDN)
