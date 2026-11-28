import { fail } from './error.js';
import { bufferSource, constantTimeEqual } from './bytes.js';
import { curveSize } from './key-use.js';
import type { AeadAlgorithm, MacAlgorithm, SignatureAlgorithm } from './algorithms.js';

// The WebCrypto calls, one per operation. Keys have already been checked
// against the algorithm (key-use.ts). WebCrypto's own failures, such as a
// key without the needed usage, become `invalid-key`.

function subtle(): SubtleCrypto {
  const crypto = globalThis.crypto;
  if (crypto?.subtle === undefined) fail('invalid-argument', 'WebCrypto (crypto.subtle) is not available in this runtime');
  return crypto.subtle;
}

async function call<Result>(operation: string, run: () => Promise<Result>): Promise<Result> {
  try {
    return await run();
  } catch (error) {
    return fail('invalid-key', `WebCrypto ${operation} failed: ${error instanceof Error ? error.message : String(error)}`, error);
  }
}

function signatureParameters(entry: SignatureAlgorithm): AlgorithmIdentifier | EcdsaParams | RsaPssParams {
  switch (entry.family) {
    // WebCrypto ECDSA signatures are already IEEE P1363 r||s, COSE's format
    // (RFC 9053 §2.1): no DER conversion.
    case 'ECDSA': return { name: 'ECDSA', hash: entry.hash };
    case 'EdDSA': return { name: 'Ed25519' };
    case 'RSA-PSS': return { name: 'RSA-PSS', saltLength: entry.saltLength };
  }
}

export async function sign(entry: SignatureAlgorithm, cryptoKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const signature = await call('sign', () => subtle().sign(signatureParameters(entry), cryptoKey, bufferSource(data)));
  return new Uint8Array(signature);
}

export async function verify(entry: SignatureAlgorithm, cryptoKey: CryptoKey, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (entry.family === 'ECDSA' && signature.length !== 2 * curveSize(cryptoKey)) return false;
  if (entry.family === 'EdDSA' && signature.length !== 64) return false;
  return call('verify', () => subtle().verify(signatureParameters(entry), cryptoKey, bufferSource(signature), bufferSource(data)));
}

/** The MAC as sent: the HMAC output, truncated for HS256/64. */
export async function createMac(entry: MacAlgorithm, cryptoKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const full = new Uint8Array(await call('sign', () => subtle().sign('HMAC', cryptoKey, bufferSource(data))));
  return full.length === entry.tagLength ? full : full.slice(0, entry.tagLength);
}

export async function verifyMac(entry: MacAlgorithm, cryptoKey: CryptoKey, data: Uint8Array, tag: Uint8Array): Promise<boolean> {
  if (tag.length !== entry.tagLength) return false;
  // Truncated tags can't use subtle.verify; recompute and compare in constant time.
  return constantTimeEqual(await createMac(entry, cryptoKey, data), tag);
}

function gcmParameters(entry: AeadAlgorithm, iv: Uint8Array, aad: Uint8Array): AesGcmParams {
  return { name: 'AES-GCM', iv: bufferSource(iv), additionalData: bufferSource(aad), tagLength: entry.tagLength * 8 };
}

/** Ciphertext with the 16-byte tag appended, as COSE carries it. */
export async function encrypt(entry: AeadAlgorithm, cryptoKey: CryptoKey, iv: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const ciphertext = await call('encrypt', () => subtle().encrypt(gcmParameters(entry, iv, aad), cryptoKey, bufferSource(plaintext)));
  return new Uint8Array(ciphertext);
}

export async function decrypt(entry: AeadAlgorithm, cryptoKey: CryptoKey, iv: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
  if (ciphertext.length < entry.tagLength) fail('decryption-failed', 'Ciphertext is shorter than the authentication tag');
  if (!cryptoKey.usages.includes('decrypt')) fail('invalid-key', 'The key does not allow decrypt');
  try {
    return new Uint8Array(await subtle().decrypt(gcmParameters(entry, iv, aad), cryptoKey, bufferSource(ciphertext)));
  } catch (error) {
    return fail('decryption-failed', 'Decryption failed: wrong key, IV or AAD, or the message was altered', error);
  }
}
