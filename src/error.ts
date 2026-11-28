export type ErrorCode =
  | 'invalid-cbor' | 'invalid-structure' | 'wrong-tag'
  | 'invalid-header' | 'duplicate-header' | 'unknown-critical-header'
  | 'missing-algorithm' | 'unprotected-algorithm' | 'unsupported-algorithm' | 'algorithm-not-allowed'
  | 'invalid-key' | 'unsupported-key' | 'key-mismatch'
  | 'missing-payload' | 'invalid-argument'
  | 'verification-failed' | 'decryption-failed';

/** The one class in the library. Every failure, from malformed CBOR to a bad
 * signature, is a CoseError with a code; WebCrypto and pure-cbor errors are
 * kept as `cause`. */
export class CoseError extends Error {
  constructor(readonly code: ErrorCode, message: string, options?: { readonly cause?: unknown }) {
    super(message, options);
    this.name = 'CoseError';
  }
}

export function fail(code: ErrorCode, message: string, cause?: unknown): never {
  throw new CoseError(code, message, cause === undefined ? undefined : { cause });
}
