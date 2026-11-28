import { fail } from './error.js';
import { requireAlgorithm } from './algorithms.js';
import { checkKeyFits, chooseAlgorithm, resolveKey } from './key-use.js';
import { authenticatedProtected, prepareHeaders } from './headers.js';
import { encodeMessage, parseMessage, resolveContent } from './message.js';
import { macStructure } from './structures.js';
import { createMac, verifyMac } from './crypto.js';
import { MessageTag } from './labels.js';
import type { HeaderMap } from './headers.js';
import type { KeyInput } from './key-use.js';
import type { DecodeOptions, MessageShape, VerifyOptions } from './message.js';

// COSE_Mac0 (RFC 9052 §6.2): a MAC with an implicit key, tag 17.

const SHAPE: MessageShape = { name: 'COSE_Mac0', tag: MessageTag.Mac0, length: 4, contentName: 'payload' };

export interface Mac0Options {
  /** An HMAC CryptoKey whose hash matches the algorithm, or an imported COSE_Key. */
  readonly key: KeyInput;
  /** An `Algorithm` value (HS256/64, HS256, HS384, HS512). Defaults to the
   * imported key's `alg`. Always written to the protected bucket. */
  readonly algorithm?: number;
  readonly payload: Uint8Array;
  readonly protectedHeaders?: HeaderMap;
  readonly unprotectedHeaders?: HeaderMap;
  readonly externalAad?: Uint8Array;
  /** Send nil instead of the payload. Default false. */
  readonly detached?: boolean;
  /** Wrap in tag 17. Default true. */
  readonly tagged?: boolean;
}

/** A COSE_Mac0 as decoded, before verification. */
export interface Mac0Message {
  readonly protectedBytes: Uint8Array;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
  readonly payload: Uint8Array | null;
  readonly tag: Uint8Array;
  readonly algorithm: number | string;
}

export interface VerifiedMac0 {
  readonly algorithm: number;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
  readonly payload: Uint8Array;
}

export async function mac0(options: Mac0Options): Promise<Uint8Array> {
  const key = resolveKey(options.key);
  const entry = requireAlgorithm(chooseAlgorithm(options.algorithm, key), 'mac');
  checkKeyFits(entry, key);
  const headers = prepareHeaders(entry.id, options.protectedHeaders, options.unprotectedHeaders, undefined);
  const toBeMaced = macStructure({
    context: 'MAC0', protectedBytes: headers.protectedBytes, payload: options.payload,
    ...(options.externalAad === undefined ? {} : { externalAad: options.externalAad }),
  });
  const tag = await createMac(entry, key.cryptoKey, toBeMaced);
  const content = options.detached === true ? null : options.payload;
  return encodeMessage(SHAPE, options.tagged !== false, [headers.protectedBytes, headers.unprotectedHeaders, content, tag]);
}

/** Decode and check structure and headers, without verifying. */
export function decodeMac0(message: Uint8Array, options?: DecodeOptions): Mac0Message {
  const parsed = parseMessage(message, SHAPE, options);
  return {
    protectedBytes: parsed.protectedBytes,
    protectedHeaders: parsed.protectedHeaders,
    unprotectedHeaders: parsed.unprotectedHeaders,
    payload: parsed.content,
    tag: parsed.trailer!,
    algorithm: parsed.algorithm,
  };
}

/** Verify a COSE_Mac0; rejects with `verification-failed` for a wrong tag. */
export async function verifyMac0(message: Uint8Array, key: KeyInput, options?: VerifyOptions): Promise<VerifiedMac0> {
  const resolvedKey = resolveKey(key);
  const parsed = parseMessage(message, SHAPE, options);
  const entry = requireAlgorithm(parsed.algorithm, 'mac', options?.algorithms);
  checkKeyFits(entry, resolvedKey);
  const payload = resolveContent(parsed, options?.detachedPayload, SHAPE);
  const toBeMaced = macStructure({
    context: 'MAC0', protectedBytes: authenticatedProtected(parsed), payload,
    ...(options?.externalAad === undefined ? {} : { externalAad: options.externalAad }),
  });
  if (!await verifyMac(entry, resolvedKey.cryptoKey, toBeMaced, parsed.trailer!)) {
    fail('verification-failed', 'The MAC does not verify');
  }
  return {
    algorithm: entry.id,
    protectedHeaders: parsed.protectedHeaders,
    unprotectedHeaders: parsed.unprotectedHeaders,
    payload,
  };
}
