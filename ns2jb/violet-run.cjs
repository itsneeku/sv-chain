#!/usr/bin/env node
// LDN entrypoint: listens on 0.0.0.0:39380 (or --ip ADDRESS) and runs the
// same pipeline as run.cjs without the SmileBASIC address picker or START
// command. The console connects on its own through ldnclient.
const net = require('node:net');
const {main} = require('./run.cjs');

const usage = 'Usage:\n' +
  '  node violet-run.cjs [--ip ADDRESS]\n' +
  '  node violet-run.cjs [--ip ADDRESS] --bootstrap-only\n' +
  '  node violet-run.cjs [--ip ADDRESS] --rpc\n' +
  '  node violet-run.cjs [--ip ADDRESS] --dump-firmware\n' +
  '  node violet-run.cjs [--ip ADDRESS] --repair-tag-language\n' +
  'LDN mode listens on 0.0.0.0:39380 by default; no console command is needed.';

function parseArgs(argv) {
  let ip = '0.0.0.0';
  const rest = [];
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === '--ip') {
      if (index + 1 >= argv.length) throw Error('--ip requires an IPv4 address');
      ip = argv[++index];
    } else if (arg.startsWith('--ip=')) {
      ip = arg.slice(5);
    } else {
      rest.push(arg);
    }
  }
  if (!net.isIPv4(ip)) throw Error('--ip must be an IPv4 address: ' + ip);
  return {ip, args: rest};
}

if (require.main === module) {
  try {
    const {ip, args} = parseArgs(process.argv.slice(2));
    if (args.length === 1 && args[0] === '--help') console.log(usage);
    else main([...args, ip], {ldn: true})
      .catch(error => {console.error(error.message); process.exitCode = 1;});
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = {parseArgs};
