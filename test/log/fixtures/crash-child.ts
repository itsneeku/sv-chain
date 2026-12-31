// Run as a child process by `test/log/trace.test.ts`: exercises the exit paths a parent process can't
// safely trigger on itself (SIGINT, an uncaught exception) without killing the test runner.
import { trace, tracePath } from '../../../src/log.ts';

trace({ rec: 'child-ready' });
process.stdout.write(`${tracePath()}\n`);

const mode = process.argv[2];
if (mode === 'throw') {
  setTimeout(() => {
    throw new Error('synthetic crash for test');
  }, 20);
} else if (mode === 'sigint') {
  setInterval(() => {}, 1000);
} else {
  process.stderr.write(`unknown mode: ${mode}\n`);
  process.exit(2);
}
