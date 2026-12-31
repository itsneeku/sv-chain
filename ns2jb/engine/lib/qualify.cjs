const crypto = require('node:crypto');

async function qualify(native) {
  const a = native.addresses;
  const check = (ok, message) => {if (!ok) throw Error(message);};
  const proof = {started: new Date().toISOString(), platform: a.platform};
  const code = await native.query(a.sdk);
  // Violet: /v4.0.0/sdk NSO .text is 0x5d5660 bytes decompressed and page-mapped
  // at 0x5d6000 (Ghidra .text @0x7100000000 through .plt end @0x71005d565f);
  // type 3 / permissions 5 / attributes 0 are the same code mapping.
  check(code.address === BigInt(a.sdk) && code.size === 0x5d6000n && code.type === 3 &&
    code.permissions === 5 && code.attributes === 0, 'The SDK mapping differs');
  // Violet: sdkChecksumCrc32 is sdk+0x3e18b0, nnutilZlib_crc32 (Ghidra
  // /v4.0.0/sdk @0x71003e18b0 -> nnutilZlib_crc32_z, standard zlib CRC-32);
  // CRC-32(0, sdk, 0x5d6000) over the decompressed text plus zero page padding
  // (0x5d5660 + 0x9a0 bytes) is 0xf9cddb7a = 4191017850.
  const crc = await native.call(0x3e18b0, 0, a.sdk, 0x5d6000);
  check(crc.result === 4191017850n, 'SDK checksum differs');
  const slot = a.scratch + 0x10000;
  const saved = await native.read(slot, 64);
  const marker = crypto.randomBytes(64);
  let written = false;
  try {
    await native.write(slot, marker);
    written = true;
    check((await native.read(slot, marker.length)).equals(marker), 'Fresh memory challenge failed');
    proof.memoryChallenge = marker.toString('hex');
  } finally {
    if (written && !native.connection.error) {
      await native.write(slot, saved);
      check((await native.read(slot, saved.length)).equals(saved), 'Scratch restoration failed');
      proof.scratchRestored = true;
    }
  }
  check((await native.read(a.got, 8)).readBigUInt64LE() === BigInt(a.memmove),
    'The native call did not restore its import');
  proof.importRestored = true;
  // Violet: SmileBASIC-only check, disabled — activity-report instructions at
  // sdk+0x1b18a0 (0020009121088052e6401014) have no Violet match in Ghidra
  // /v4.0.0/main or /v4.0.0/sdk and are not needed for the FS stage.
  // Violet: SmileBASIC-only check, disabled — controller getter 0x1aba00 and
  // controller table sdk+0xccca90/+0x120 have no Violet analogue in Ghidra
  // /v4.0.0/main or /v4.0.0/sdk and are not needed for the FS stage.
  // Violet: SmileBASIC-only check, disabled — activity report call (offset,
  // controller) -> 0 has no Violet target; proof.activity is omitted.
  proof.verified = true;
  proof.completed = new Date().toISOString();
  return proof;
}

module.exports = {qualify};
