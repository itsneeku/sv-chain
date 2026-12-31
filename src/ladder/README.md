# @sv-chain/ladder

Runs the ns2jb engine's ladder one rung at a time, against the frozen engine in
`sv-chain/ns2jb/`. Two ladders:

- **Qualification, through Stage 2** — `inspect-mounts`, `session`,
  `resident-core`, `worker-pool`, `scratch-preflight`, `save-space`,
  `setup-accounting`, `stage2`.
- **RO → kaiHEN** — `ro-preflight`, `ro-hold`, `ro-retained`,
  `ro-root`, `ro-fs-bootstrap`, `ro-bootstrap-pre`, `ro-package`, `ro-bind`,
  `ro-launch`, `ro-activate`, `hen-stage`, `hen-start`.

Every rung body is carried over from the live-proven original, not reauthored.

## The two structural rules

**`ro-hold` keeps the acquisition.** Stage 2 hands over a *promise*
(`deferred-fused-transaction`), and the RO rungs redeem it. Retiring between
rungs throws away the thing RO needs, so `ro-hold` acquires and holds, and
every rung after it is a client of that one held acquisition. In the Python
harness the holder was a separate process; here it is a live object owned by
`runLadder`, which shuts it down after the last rung. `ro-hold.json` is still
written — a client validates against it, and an outside process can read it.

**From `ro-fs-bootstrap` on, a failure means a console reboot.** The first
`root-native-*` command sets `report.nativeRo`, and after that the acquisition
cannot be retired cleanly. Those rungs record `rebootRequired`, print the cue
and write `ro-reboot-required.json`; the holder then abandons instead of
retiring. A native-RO acquisition only becomes retire-safe again once the
ladder reaches `ro-activate`'s package release.

## What is checked offline, and what cannot be

`node --test 'test/ladder/*.test.ts'`.

| Rung | Offline |
|---|---|
| `ro-preflight` | reaches the real engine `Session` and fails closed; the byte comparisons themselves need a console |
| `ro-hold` | the retire/abandon decision is a pure function and is tested as a table; the acquisition is not |
| `ro-retained`, `ro-fs-bootstrap`, `ro-bootstrap-pre`, `ro-launch` | **no** — they read real fsp-srv memory and race real IPC; a mock passing them would prove nothing |
| `ro-root`, `ro-package`, `ro-bind`, `ro-activate`, `hen-start` | structure only (the reboot-boundary control covers the failure path); the console work needs hardware |
| `hen-stage` | the release enumeration, the delete rule and the size budgets are tested against the real `res/kaihen` |

The same gap blocks four of the qualification rungs: there is no
save-filesystem/CMIF mock, and nobody has built one.

Host-only mistakes — a missing kaiHEN release, an RO image over
`package.cjs`'s 0x40000 limit, a bootstrap over the NRO text segment — are
checked before the first rung runs, because finding them at R6 or R10 costs a
reboot.
