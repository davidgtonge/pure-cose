import type { Value } from 'pure-cbor';
import { fail } from './error.js';
import { requireAlgorithm } from './algorithms.js';
import { checkKeyFits, chooseAlgorithm, resolveKey } from './key-use.js';
import { authenticatedProtected, prepareHeaders } from './headers.js';
import { encodeMessage, parseMessage, resolveContent } from './message.js';
import { encStructure } from './structures.js';
import { decrypt, encrypt } from './crypto.js';
import { HeaderLabel, MessageTag } from './labels.js';
import type { AeadAlgorithm } from './algorithms.js';
import type { HeaderMap, Headers, Label } from './headers.js';
import type { KeyInput } from './key-use.js';
import type { DecodeOptions, MessageShape } from './message.js';

// COSE_Encrypt0 (RFC 9052 §5.2): AEAD with an implicit key, tag 16.

const SHAPE: MessageShape = { name: 'COSE_Encrypt0', tag: MessageTag.Encrypt0, length: 3, contentName: 'ciphertext' };

export interface Encrypt0Options {
  /** An AES-GCM CryptoKey of the algorithm's length, or an imported COSE_Key. */
  readonly key: KeyInput;
  /** An `Algorithm` value (A128GCM, A192GCM, A256GCM). Defaults to the
   * imported key's `alg`. Always written to the protected bucket. */
  readonly algorithm?: number;
  readonly plaintext: Uint8Array;
  /** The 12-byte nonce, sent in the unprotected IV header. Default: 12 random
   * bytes from crypto.getRandomValues. Never reuse one with the same key. */
  readonly iv?: Uint8Array;
  readonly protectedHeaders?: HeaderMap;
  readonly unprotectedHeaders?: HeaderMap;
  readonly externalAad?: Uint8Array;
  /** Send nil instead of the ciphertext; the recipient supplies it. Default false. */
  readonly detached?: boolean;
  /** Wrap in tag 16. Default true. */
  readonly tagged?: boolean;
}

export interface DecryptOptions extends DecodeOptions {
  readonly externalAad?: Uint8Array;
  /** The ciphertext of a message that carries nil in its place. */
  readonly detachedCiphertext?: Uint8Array;
  /** Base IV for a message with a Partial IV header (RFC 9052 §3.1).
   * Defaults to the imported key's Base IV. */
  readonly baseIv?: Uint8Array;
  readonly algorithms?: readonly number[];
}

/** A COSE_Encrypt0 as decoded, before decryption. */
export interface Encrypt0Message {
  readonly protectedBytes: Uint8Array;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
  readonly ciphertext: Uint8Array | null;
  readonly algorithm: number | string;
}

export interface DecryptedEncrypt0 {
  readonly algorithm: number;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
  readonly plaintext: Uint8Array;
}

function headerBytes(headers: Headers, label: Label): Uint8Array | undefined {
  const value = headers.protectedHeaders.has(label) ? headers.protectedHeaders.get(label) : headers.unprotectedHeaders.get(label);
  return value as Uint8Array | undefined;  // type already checked by checkHeaders
}

/** The nonce: the IV header, or the Partial IV left-padded with zeros and
 * XORed into the Base IV (RFC 9052 §3.1). */
function nonceFor(entry: AeadAlgorithm, headers: Headers, baseIv: Uint8Array | undefined): Uint8Array {
  const iv = headerBytes(headers, HeaderLabel.iv);
  if (iv !== undefined) {
    if (iv.length !== entry.ivLength) fail('invalid-header', `${entry.name} needs a ${entry.ivLength}-byte IV, not ${iv.length}`);
    return iv;
  }
  const partialIv = headerBytes(headers, HeaderLabel.partialIv);
  if (partialIv === undefined) fail('invalid-header', 'The message has no IV or Partial IV header');
  if (baseIv === undefined) fail('invalid-argument', 'The message has a Partial IV; pass baseIv (or a key imported with one)');
  if (baseIv.length !== entry.ivLength) fail('invalid-key', `Base IV must be ${entry.ivLength} bytes`);
  if (partialIv.length > entry.ivLength) fail('invalid-header', `Partial IV is longer than ${entry.ivLength} bytes`);
  const nonce = new Uint8Array(baseIv);
  const padding = entry.ivLength - partialIv.length;
  for (let index = 0; index < partialIv.length; index++) nonce[padding + index]! ^= partialIv[index]!;
  return nonce;
}

export async function encrypt0(options: Encrypt0Options): Promise<Uint8Array> {
  const key = resolveKey(options.key);
  const entry = requireAlgorithm(chooseAlgorithm(options.algorithm, key), 'aead');
  checkKeyFits(entry, key);
  if (!(options.plaintext instanceof Uint8Array)) fail('invalid-argument', 'plaintext must be a Uint8Array');
  const iv = options.iv ?? globalThis.crypto.getRandomValues(new Uint8Array(entry.ivLength));
  if (!(iv instanceof Uint8Array) || iv.length !== entry.ivLength) fail('invalid-argument', `iv must be ${entry.ivLength} bytes`);
  const ivHeader = new Map<Label, Value>([[HeaderLabel.iv, iv]]);
  for (const bucket of [options.protectedHeaders, options.unprotectedHeaders]) {
    if (bucket instanceof Map && bucket.has(HeaderLabel.partialIv)) fail('invalid-argument', 'Partial IV is not supported when encrypting');
  }
  const headers = prepareHeaders(entry.id, options.protectedHeaders, options.unprotectedHeaders, ivHeader);
  const aad = encStructure({
    context: 'Encrypt0', protectedBytes: headers.protectedBytes,
    ...(options.externalAad === undefined ? {} : { externalAad: options.externalAad }),
  });
  const ciphertext = await encrypt(entry, key.cryptoKey, iv, aad, options.plaintext);
  const content = options.detached === true ? null : ciphertext;
  return encodeMessage(SHAPE, options.tagged !== false, [headers.protectedBytes, headers.unprotectedHeaders, content]);
}

/** Decode and check structure and headers, without decrypting. */
export function decodeEncrypt0(message: Uint8Array, options?: DecodeOptions): Encrypt0Message {
  const parsed = parseMessage(message, SHAPE, options);
  return {
    protectedBytes: parsed.protectedBytes,
    protectedHeaders: parsed.protectedHeaders,
    unprotectedHeaders: parsed.unprotectedHeaders,
    ciphertext: parsed.content,
    algorithm: parsed.algorithm,
  };
}

/** Decrypt a COSE_Encrypt0; rejects with `decryption-failed` when the key,
 * nonce, AAD or ciphertext is wrong. */
export async function decrypt0(message: Uint8Array, key: KeyInput, options?: DecryptOptions): Promise<DecryptedEncrypt0> {
  const resolvedKey = resolveKey(key);
  const parsed = parseMessage(message, SHAPE, options);
  const entry = requireAlgorithm(parsed.algorithm, 'aead', options?.algorithms);
  checkKeyFits(entry, resolvedKey);
  const nonce = nonceFor(entry, parsed, options?.baseIv ?? resolvedKey.baseIv);
  const ciphertext = resolveContent(parsed, options?.detachedCiphertext, SHAPE);
  const aad = encStructure({
    context: 'Encrypt0', protectedBytes: authenticatedProtected(parsed),
    ...(options?.externalAad === undefined ? {} : { externalAad: options.externalAad }),
  });
  return {
    algorithm: entry.id,
    protectedHeaders: parsed.protectedHeaders,
    unprotectedHeaders: parsed.unprotectedHeaders,
    plaintext: await decrypt(entry, resolvedKey.cryptoKey, nonce, aad, ciphertext),
  };
}
