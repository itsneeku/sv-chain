// `runDoctor` needs a real wifi phy and CAP_NET_ADMIN/CAP_NET_RAW (see
// `@sv-chain/radio`'s own README) — not something to call from an automated
// test; `@sv-chain/radio/test` already covers its own offline behavior. This
// file covers what `@sv-chain/cli` owns: the offline-mock collapse of `sv-chain run`
// into one command, and `sv-chain leak`'s pure decode path.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runLeak } from "../../src/cli/leak.ts";
import { runOfflineMock } from "../../src/cli/run.ts";
import { loadProdKeys } from "../../src/cli/keys.ts";
import { tracePath } from "../../src/log.ts";

test("sv-chain run --offline-mock runs the implemented rungs against the real engine", { timeout: 15_000 }, async () => {
  // Not DEFAULT_STAGES: the offline MockConsole does not model inspect-mounts'
  // mount-table walk yet. `test/ladder/ladder.test.ts` covers its pre-check
  // and negative control directly; `session` alone is what this offline mode can
  // run end to end today.
  const { results, mock } = await runOfflineMock({ P: 0x2000000000, main: 0x7100000000, sdk: 0x7100600000 }, ["session"]);
  assert.equal(results.length, 1);
  assert.equal(results[0]!.verdict, "PASS", JSON.stringify(results[0]));
  assert.ok(mock.stats.requestsExecuted >= 1);
});

test("sv-chain leak with neither a session nor a capture says so instead of returning a verdict", { timeout: 15_000 }, async () => {
  await assert.rejects(runLeak({}), /live session or --input/);
});

/**
 * Reads the trace once the record we are waiting for has landed.
 *
 * `trace()` appends fire-and-forget so the radio path never waits on disk, which means a read
 * taken the instant after the call can legitimately find nothing yet — this test used to fail
 * intermittently for exactly that reason. Waiting for the record is the fix; waiting for a
 * fixed delay would only make the flake rarer.
 */
async function traceOnceItMentions(needle: string, timeoutMs = 5_000): Promise<string> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const text = await readFile(tracePath(), "utf8").catch(() => "");
    if (text.includes(needle)) return text;
    if (Date.now() > until) return text;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

test("loading prod.keys logs the key names, never the key bytes", { timeout: 15_000 }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "sv-chain-keys-test-"));
  const file = join(dir, "prod.keys");
  const secretHex = "a1b2c3d4e5f60708a1b2c3d4e5f60708"; // 16 bytes, shaped like a real entry
  await writeFile(file, `aes_kek_generation_source = ${secretHex}\n# comment\n`);

  const keys = await loadProdKeys(file);
  assert.equal(keys.size, 1);

  const text = await traceOnceItMentions("aes_kek_generation_source");
  assert.ok(text.includes("aes_kek_generation_source"), "the key's name should reach the trace");
  assert.ok(!text.includes(secretHex), "the key's bytes must never reach the trace");
  await rm(dir, { recursive: true, force: true });
});
