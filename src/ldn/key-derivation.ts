import { createDecipheriv, createHash } from 'node:crypto';

export class MissingKey extends Error {
  readonly name_: string;
  constructor(name: string) {
    super(
      `prod.keys has no ${name}; dump the keys again from a console on a recent system version`,
    );
    this.name_ = name;
  }
}

// The prod.keys entries each LDN protocol's key derivation reads.
export const KEYS_NEEDED: ReadonlyMap<number, readonly string[]> = new Map([
  [1, ['aes_kek_generation_source', 'aes_key_generation_source', 'master_key_00']],
  [3, ['aes_kek_generation_source', 'aes_key_generation_source', 'master_key_12']],
]);

/** The prod.keys entries `protocols`' key derivation needs that `keys` lacks, in KEYS_NEEDED order. */
export function missingKeys(
  keys: ReadonlyMap<string, Uint8Array>,
  protocols: readonly number[] = Array.from(KEYS_NEEDED.keys()),
): string[] {
  const names = new Set<string>();
  for (const protocol of protocols) {
    for (const name of KEYS_NEEDED.get(protocol) ?? []) names.add(name);
  }
  return Array.from(names).filter((name) => (keys.get(name)?.length ?? 0) !== 16);
}

export const CHALLENGE_KEY = hex(
  'f84b487fb37251c263bf11609036589266af70ca79b44c93c7370c5769c0f602',
);
export const CHALLENGE_KEY_DEV = hex(
  '5a0fbfb5b5c5a2733439401b3d46938343f5d2f494224a7c007b61eaacbc1f20',
);

export function hex(text: string): Uint8Array {
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export interface KeyDerivationOverrides {
  advertiseKey?: Uint8Array;
  dataKey?: Uint8Array;
  challengeKey?: Uint8Array;
}

export class KeyDerivation {
  private readonly keys: ReadonlyMap<string, Uint8Array>;
  private readonly protocol: number;
  private readonly overrides: KeyDerivationOverrides;

  constructor(keys: ReadonlyMap<string, Uint8Array>, protocol: number, overrides: KeyDerivationOverrides = {}) {
    this.keys = keys;
    this.protocol = protocol;
    this.overrides = overrides;
  }

  private decryptKey(key: Uint8Array, kek: Uint8Array): Uint8Array {
    const decipher = createDecipheriv('aes-128-ecb', kek, null);
    decipher.setAutoPadding(false);
    const a = decipher.update(key);
    const b = decipher.final();
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  private key(name: string): Uint8Array {
    const value = this.keys.get(name);
    if (value === undefined) throw new MissingKey(name);
    return value;
  }

  private selectMasterKey(): Uint8Array {
    if (this.protocol === 1) return this.key('master_key_00');
    if (this.protocol === 3) return this.key('master_key_12');
    throw new Error(`Key derivation for protocol version ${this.protocol} is not supported`);
  }

  private deriveKey(data: Uint8Array, source: Uint8Array): Uint8Array {
    const aesKekGenerationSource = this.key('aes_kek_generation_source');
    const aesKeyGenerationSource = this.key('aes_key_generation_source');

    let key = this.selectMasterKey();
    key = this.decryptKey(aesKekGenerationSource, key);
    key = this.decryptKey(source, key);
    key = this.decryptKey(aesKeyGenerationSource, key);
    return this.decryptKey(createHash('sha256').update(data).digest().subarray(0, 16), key);
  }

  deriveAuthenticationKey(clientRandom: Uint8Array): Uint8Array {
    const source = hex('f1e7018419a84f711da714c2cf919c9c');
    return this.deriveKey(clientRandom, source);
  }

  deriveDataKey(serverRandom: Uint8Array, password: Uint8Array): Uint8Array {
    if (this.overrides.dataKey) return this.overrides.dataKey;
    const source = hex('f1e7018419a84f711da714c2cf919c9c');
    return this.deriveKey(concat(serverRandom, password), source);
  }

  deriveAdvertiseKey(data: Uint8Array): Uint8Array {
    if (this.overrides.advertiseKey) return this.overrides.advertiseKey;
    const source = hex('191884743e24c77d87c69e4207d0c438');
    return this.deriveKey(data, source);
  }

  challengeKey(dev: boolean): Uint8Array {
    if (this.overrides.challengeKey) return this.overrides.challengeKey;
    return dev ? CHALLENGE_KEY_DEV : CHALLENGE_KEY;
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}
