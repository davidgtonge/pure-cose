import { fail } from './error.js';
import type { AlgorithmEntry } from './algorithms.js';

// Which key may be used with which algorithm: COSE_Key's own `alg`, and the
// WebCrypto key's type, curve, hash and length.

/** A key imported from a COSE_Key, with the parameters WebCrypto has no room for. */
export interface ImportedKey {
  readonly cryptoKey: CryptoKey;
  /** The COSE_Key `alg` (or the one passed to importKey): when set, the key
   * may only be used with this algorithm (RFC 9052 §7.1). */
  readonly algorithm: number | undefined;
  readonly keyId: Uint8Array | undefined;
  /** COSE_Key Base IV, used with a Partial IV header. */
  readonly baseIv: Uint8Array | undefined;
}

/** Any key argument: a WebCrypto key, or one imported from a COSE_Key. */
export type KeyInput = CryptoKey | ImportedKey;

export interface ResolvedKey {
  readonly cryptoKey: CryptoKey;
  readonly algorithm: number | undefined;
  readonly baseIv: Uint8Array | undefined;
}

/** The algorithm to create a message with: the one asked for, else the key's. */
export function chooseAlgorithm(requested: number | undefined, key: ResolvedKey): number {
  const algorithm = requested ?? key.algorithm;
  if (algorithm === undefined) fail('missing-algorithm', 'Pass algorithm, or a key imported with one');
  return algorithm;
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return typeof CryptoKey === 'function' && value instanceof CryptoKey;
}

export function resolveKey(key: KeyInput): ResolvedKey {
  if (isCryptoKey(key)) return { cryptoKey: key, algorithm: undefined, baseIv: undefined };
  if (typeof key === 'object' && key !== null && isCryptoKey((key as ImportedKey).cryptoKey)) {
    const imported = key as ImportedKey;
    return { cryptoKey: imported.cryptoKey, algorithm: imported.algorithm, baseIv: imported.baseIv };
  }
  return fail('invalid-argument', 'key must be a CryptoKey or the result of importKey');
}

const CURVE_SIZES: Readonly<Record<string, number>> = { 'P-256': 32, 'P-384': 48, 'P-521': 66 };

function keyHash(cryptoKey: CryptoKey): string | undefined {
  const hash = (cryptoKey.algorithm as Partial<RsaHashedKeyAlgorithm>).hash;
  return typeof hash === 'object' && hash !== null ? hash.name : undefined;
}

/** Bytes in one ECDSA coordinate for this key, so r||s is twice that. */
export function curveSize(cryptoKey: CryptoKey): number {
  const curve = (cryptoKey.algorithm as Partial<EcKeyAlgorithm>).namedCurve;
  const size = curve === undefined ? undefined : CURVE_SIZES[curve];
  if (size === undefined) fail('unsupported-key', `Unsupported curve ${String(curve)}`);
  return size;
}

/** Throws `key-mismatch` unless the key can be used with `entry`. */
export function checkKeyFits(entry: AlgorithmEntry, key: ResolvedKey): void {
  if (key.algorithm !== undefined && key.algorithm !== entry.id) {
    fail('key-mismatch', `The key is restricted to algorithm ${key.algorithm}, not ${entry.name}`);
  }
  const cryptoKey = key.cryptoKey;
  const name = cryptoKey.algorithm.name;
  const mismatch = (expected: string): never => fail('key-mismatch', `${entry.name} needs ${expected}, not a ${name} key`);
  switch (entry.kind) {
    case 'signature':
      if (entry.family === 'ECDSA') {
        if (name !== 'ECDSA') mismatch('an ECDSA key');
        curveSize(cryptoKey);
      } else if (entry.family === 'EdDSA') {
        if (name !== 'Ed25519') mismatch('an Ed25519 key');
      } else if (name !== 'RSA-PSS' || keyHash(cryptoKey) !== entry.hash) {
        mismatch(`an RSA-PSS key with ${entry.hash}`);
      }
      return;
    case 'mac':
      if (name !== 'HMAC' || keyHash(cryptoKey) !== entry.hash) mismatch(`an HMAC key with ${entry.hash}`);
      return;
    case 'aead':
      if (name !== 'AES-GCM' || (cryptoKey.algorithm as Partial<AesKeyAlgorithm>).length !== entry.keyLength * 8) {
        mismatch(`a ${entry.keyLength * 8}-bit AES-GCM key`);
      }
      return;
  }
}
