import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { createTracer, DeadlineExceeded } from '../../src/log.ts';

const FIXTURE = fileURLToPath(new URL('./fixtures/crash-child.ts', import.meta.url));

async function tmpDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), 'sv-chain-log-test-'));
}

async function records(path: string): Promise<Record<string, unknown>[]> {
  const text = await readFile(path, 'utf8');
  return text
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

test('every line is valid JSONL carrying the existing rec shape plus a monotonic offset', { timeout: 5_000 }, async () => {
  const dir = await tmpDir();
  const tracer = createTracer({ dir, installExitHandlers: false });
  tracer.rec({ rec: 'scan', channel: 1 });
  tracer.rec({ rec: 'scan', channel: 6 });
  await tracer.close();

  const lines = await records(tracer.path);
  assert.ok(lines.length >= 3, 'trace-start, two scans, trace-end');
  for (const line of lines) {
    assert.equal(typeof line['rec'], 'string');
    assert.equal(typeof line['t'], 'number');
    assert.equal(typeof line['dt_ms'], 'number');
  }
  const scans = lines.filter((l) => l['rec'] === 'scan');
  assert.deepEqual(
    scans.map((s) => s['channel']),
    [1, 6],
  );
  assert.ok((scans[1]!['dt_ms'] as number) >= (scans[0]!['dt_ms'] as number));
  await rm(dir, { recursive: true, force: true });
});

test('the watchdog fires when nothing has been logged for a while', { timeout: 5_000 }, async () => {
  const dir = await tmpDir();
  const tracer = createTracer({ dir, watchdogIdleMs: 40, watchdogCheckMs: 15, installExitHandlers: false });
  tracer.begin('scan dwell channel 1'); // left outstanding on purpose, never ended
  await new Promise((r) => setTimeout(r, 200));
  await tracer.close();

  const lines = await records(tracer.path);
  const watchdog = lines.find((l) => l['rec'] === 'watchdog');
  assert.ok(watchdog, 'expected a watchdog record');
  assert.ok((watchdog!['idleMs'] as number) >= 40);
  const outstanding = watchdog!['outstanding'] as Array<{ what: string }>;
  assert.ok(outstanding.some((o) => o.what === 'scan dwell channel 1'));
  await rm(dir, { recursive: true, force: true });
});

test('deadline() rejects naming what it waited for and logs the expiry', { timeout: 5_000 }, async () => {
  const dir = await tmpDir();
  const tracer = createTracer({ dir, installExitHandlers: false });
  const never = new Promise<void>(() => {});

  await assert.rejects(
    tracer.deadline(never, 30, 'netlink request type=7'),
    (err: unknown) => err instanceof DeadlineExceeded && err.what === 'netlink request type=7' && err.ms === 30,
  );
  await tracer.close();

  const lines = await records(tracer.path);
  const expired = lines.find((l) => l['rec'] === 'deadline-exceeded');
  assert.ok(expired);
  assert.equal(expired!['op'], 'netlink request type=7');
  await rm(dir, { recursive: true, force: true });
});

test('an uncaught exception still flushes the trace and prints where it is', { timeout: 10_000 }, async () => {
  const dir = await tmpDir();
  const child = spawn(process.execPath, [FIXTURE, 'throw'], { env: { ...process.env, SV_CHAIN_TRACE_DIR: dir } });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => (stdout += chunk));
  child.stderr.on('data', (chunk) => (stderr += chunk));
  const exitCode = await new Promise<number | null>((resolve) => child.on('exit', resolve));

  assert.equal(exitCode, 1);
  assert.match(stderr, /\[sv-chain\] trace: .*\u2014 last op: /);
  const tracePath = stdout.trim().split('\n')[0]!;
  const lines = await records(tracePath);
  const end = lines.at(-1);
  assert.equal(end?.['rec'], 'trace-end');
  assert.equal(end?.['reason'], 'uncaughtException');
  await rm(dir, { recursive: true, force: true });
});

test('a SIGINT still flushes the trace', { timeout: 10_000 }, async () => {
  const dir = await tmpDir();
  const child = spawn(process.execPath, [FIXTURE, 'sigint'], { env: { ...process.env, SV_CHAIN_TRACE_DIR: dir } });
  let stdout = '';
  const firstLine = new Promise<string>((resolve) => {
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      if (stdout.includes('\n')) resolve(stdout.split('\n')[0]!);
    });
  });
  const tracePath = await firstLine;
  await new Promise((r) => setTimeout(r, 50));
  child.kill('SIGINT');
  const exitCode = await new Promise<number | null>((resolve) => child.on('exit', resolve));

  assert.equal(exitCode, 130);
  const lines = await records(tracePath);
  const end = lines.at(-1);
  assert.equal(end?.['rec'], 'trace-end');
  assert.equal(end?.['reason'], 'SIGINT');
  await rm(dir, { recursive: true, force: true });
});
