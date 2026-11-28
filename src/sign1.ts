import { fail } from './error.js';
import { requireAlgorithm } from './algorithms.js';
import { checkKeyFits, chooseAlgorithm, resolveKey } from './key-use.js';
import { authenticatedProtected, prepareHeaders } from './headers.js';
import { encodeMessage, parseMessage, resolveContent } from './message.js';
import { sigStructure } from './structures.js';
import { sign, verify } from './crypto.js';
import { MessageTag } from './labels.js';
import type { HeaderMap } from './headers.js';
import type { KeyInput } from './key-use.js';
import type { DecodeOptions, MessageShape, VerifyOptions } from './message.js';

// COSE_Sign1 (RFC 9052 §4.2): one signer, tag 18.

const SHAPE: MessageShape = { name: 'COSE_Sign1', tag: MessageTag.Sign1, length: 4, contentName: 'payload' };

export interface Sign1Options {
  /** A private key: an ECDSA, Ed25519 or RSA-PSS CryptoKey, or an imported COSE_Key. */
  readonly key: KeyInput;
  /** An `Algorithm` value. Defaults to the imported key's `alg`. Always
   * written to the protected bucket. */
  readonly algorithm?: number;
  readonly payload: Uint8Array;
  readonly protectedHeaders?: HeaderMap;
  readonly unprotectedHeaders?: HeaderMap;
  readonly externalAad?: Uint8Array;
  /** Send nil instead of the payload; the verifier supplies it. Default false. */
  readonly detached?: boolean;
  /** Wrap in tag 18. Default true. */
  readonly tagged?: boolean;
}

/** A COSE_Sign1 as decoded, before verification. */
export interface Sign1Message {
  readonly protectedBytes: Uint8Array;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
  /** null when detached. */
  readonly payload: Uint8Array | null;
  readonly signature: Uint8Array;
  /** The `alg` header as sent (not yet checked as supported). */
  readonly algorithm: number | string;
}

export interface VerifiedSign1 {
  readonly algorithm: number;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
  readonly payload: Uint8Array;
}

export async function sign1(options: Sign1Options): Promise<Uint8Array> {
  const key = resolveKey(options.key);
  const entry = requireAlgorithm(chooseAlgorithm(options.algorithm, key), 'signature');
  checkKeyFits(entry, key);
  const headers = prepareHeaders(entry.id, options.protectedHeaders, options.unprotectedHeaders, undefined);
  const toBeSigned = sigStructure({
    context: 'Signature1', bodyProtected: headers.protectedBytes, payload: options.payload,
    ...(options.externalAad === undefined ? {} : { externalAad: options.externalAad }),
  });
  const signature = await sign(entry, key.cryptoKey, toBeSigned);
  const content = options.detached === true ? null : options.payload;
  return encodeMessage(SHAPE, options.tagged !== false, [headers.protectedBytes, headers.unprotectedHeaders, content, signature]);
}

/** Decode and check structure and headers, without verifying: for reading
 * `kid` to choose a key. Never trust the payload from this. */
export function decodeSign1(message: Uint8Array, options?: DecodeOptions): Sign1Message {
  const parsed = parseMessage(message, SHAPE, options);
  return {
    protectedBytes: parsed.protectedBytes,
    protectedHeaders: parsed.protectedHeaders,
    unprotectedHeaders: parsed.unprotectedHeaders,
    payload: parsed.content,
    signature: parsed.trailer!,
    algorithm: parsed.algorithm,
  };
}

/** Verify a COSE_Sign1; resolves with its headers and payload, or rejects
 * with a CoseError (`verification-failed` for a bad signature). */
export async function verifySign1(message: Uint8Array, key: KeyInput, options?: VerifyOptions): Promise<VerifiedSign1> {
  const resolvedKey = resolveKey(key);
  const parsed = parseMessage(message, SHAPE, options);
  const entry = requireAlgorithm(parsed.algorithm, 'signature', options?.algorithms);
  checkKeyFits(entry, resolvedKey);
  const payload = resolveContent(parsed, options?.detachedPayload, SHAPE);
  const toBeSigned = sigStructure({
    context: 'Signature1', bodyProtected: authenticatedProtected(parsed), payload,
    ...(options?.externalAad === undefined ? {} : { externalAad: options.externalAad }),
  });
  if (!await verify(entry, resolvedKey.cryptoKey, toBeSigned, parsed.trailer!)) {
    fail('verification-failed', 'The signature does not verify');
  }
  return {
    algorithm: entry.id,
    protectedHeaders: parsed.protectedHeaders,
    unprotectedHeaders: parsed.unprotectedHeaders,
    payload,
  };
}
